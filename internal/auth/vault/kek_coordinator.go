package vault

import (
	"context"
	"encoding/json"
	"log/slog"
	"slices"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

const (
	kekHeartbeatHashKey = "goroute:kek:heartbeats"
	kekHeartbeatTTL     = 30 * time.Second
	kekHeartbeatPeriod  = 2 * time.Second
	kekPollPeriod       = 5 * time.Second
)

// KEKReplicaHeartbeat records a replica's non-secret KEK fingerprints in Redis.
type KEKReplicaHeartbeat struct {
	ReplicaID string    `json:"replica_id"`
	PrimaryFP string    `json:"primary_fp"`
	KnownFPs  []string  `json:"known_fps"`
	UpdatedAt time.Time `json:"updated_at"`
}

// KEKStagingReport summarizes whether all live replicas have staged a candidate KEK.
type KEKStagingReport struct {
	CandidateFingerprint string   `json:"candidate_fingerprint"`
	LiveReplicas         []string `json:"live_replicas"`
	StagedReplicas       []string `json:"staged_replicas"`
	MissingReplicas      []string `json:"missing_replicas"`
	AllStaged            bool     `json:"all_staged"`
	Verified             bool     `json:"verified"`
	CheckError           string   `json:"check_error,omitempty"`
}

// KEKCoordinator coordinates multi-replica Vault KEK staging and promotion using
// non-secret SHA-256 fingerprints only (never transmitting key bytes over Redis or DB).
type KEKCoordinator struct {
	replicaID string
	vault     KEKProvider
	repo      storage.KEKStateRepository
	redis     *storage.RedisFabric
	degraded  atomic.Bool
	activeFP  atomic.Value
	started   atomic.Bool
	stopCh    chan struct{}
	doneCh    chan struct{}
}

// NewKEKCoordinator constructs a multi-replica KEK coordinator for vault.
func NewKEKCoordinator(replicaID string, v KEKProvider, repo storage.KEKStateRepository, redisFabric *storage.RedisFabric) *KEKCoordinator {
	if strings.TrimSpace(replicaID) == "" {
		replicaID = "replica-" + uuid.NewString()[:8]
	}
	c := &KEKCoordinator{
		replicaID: replicaID,
		vault:     v,
		repo:      repo,
		redis:     redisFabric,
		stopCh:    make(chan struct{}),
		doneCh:    make(chan struct{}),
	}
	if v != nil {
		c.activeFP.Store(v.Fingerprint())
	}
	return c
}

// ReplicaID returns the coordinator's unique replica identifier.
func (c *KEKCoordinator) ReplicaID() string {
	if c == nil {
		return ""
	}
	return c.replicaID
}

// IsDegraded reports whether the authoritative active KEK fingerprint is not staged
// in this replica's Vault, requiring load-balancer draining (/readyz 503).
func (c *KEKCoordinator) IsDegraded() bool {
	return c != nil && c.degraded.Load()
}

// Start launches background Redis heartbeat publishing and authoritative kek_state polling.
func (c *KEKCoordinator) Start(ctx context.Context) {
	if c == nil || c.vault == nil {
		return
	}
	if !c.started.CompareAndSwap(false, true) {
		return
	}
	if err := c.publishHeartbeat(ctx); err != nil {
		slog.WarnContext(ctx, "Initial Vault KEK replica heartbeat publish failed",
			slog.String("component", "vault"),
			slog.String("replica_id", c.replicaID),
			slog.String("error", err.Error()),
		)
	}
	c.syncFromAuthoritativeState(ctx)

	go func() {
		defer close(c.doneCh)
		hbTicker := time.NewTicker(kekHeartbeatPeriod)
		pollTicker := time.NewTicker(kekPollPeriod)
		defer hbTicker.Stop()
		defer pollTicker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-c.stopCh:
				return
			case <-hbTicker.C:
				if err := c.publishHeartbeat(ctx); err != nil {
					slog.WarnContext(ctx, "Periodic Vault KEK replica heartbeat publish failed",
						slog.String("component", "vault"),
						slog.String("replica_id", c.replicaID),
						slog.String("error", err.Error()),
					)
				}
			case <-pollTicker.C:
				c.syncFromAuthoritativeState(ctx)
			}
		}
	}()
}

// Stop terminates background heartbeat and polling goroutines and deregisters
// this replica's heartbeat from Redis so rolling restarts do not leave ghost peers.
func (c *KEKCoordinator) Stop() {
	if c == nil {
		return
	}
	select {
	case <-c.stopCh:
	default:
		close(c.stopCh)
	}
	if c.started.Load() {
		select {
		case <-c.doneCh:
		case <-time.After(500 * time.Millisecond):
		}
	}
	if c.redis != nil && c.redis.Client() != nil && c.replicaID != "" {
		deregCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = c.redis.Client().HDel(deregCtx, kekHeartbeatHashKey, c.replicaID).Err()
	}
}

// HandleRotationEvent reconciles this replica's Vault when a peer rotates to targetFP.
// Returns true if targetFP is active/promoted locally, or false if the replica is now degraded.
func (c *KEKCoordinator) HandleRotationEvent(ctx context.Context, targetFP string) bool {
	if c == nil || c.vault == nil || strings.TrimSpace(targetFP) == "" {
		return true
	}
	c.activeFP.Store(targetFP)
	if c.vault.PromoteByFingerprint(targetFP) {
		c.degraded.Store(false)
		if err := c.publishHeartbeat(ctx); err != nil {
			slog.WarnContext(ctx, "Vault KEK heartbeat refresh after promotion failed",
				slog.String("component", "vault"),
				slog.String("replica_id", c.replicaID),
				slog.String("error", err.Error()),
			)
		}
		return true
	}
	c.degraded.Store(true)
	slog.ErrorContext(ctx, "Vault KEK rotated to unstaged fingerprint; marking replica degraded for /readyz draining",
		slog.String("component", "vault"),
		slog.String("replica_id", c.replicaID),
		slog.String("target_fingerprint", targetFP),
	)
	return false
}

// CheckStaging inspects live replica heartbeats to verify whether candidateFP is staged
// across all active peers. When Redis is absent, the replica set consists of self only.
func (c *KEKCoordinator) CheckStaging(ctx context.Context, candidateFP string) KEKStagingReport {
	report := KEKStagingReport{
		CandidateFingerprint: candidateFP,
		LiveReplicas:         []string{},
		StagedReplicas:       []string{},
		MissingReplicas:      []string{},
	}
	if c == nil || c.vault == nil {
		report.AllStaged = true
		report.Verified = true
		return report
	}
	if c.redis == nil || c.redis.Client() == nil {
		report.LiveReplicas = []string{c.replicaID}
		report.StagedReplicas = []string{c.replicaID}
		report.AllStaged = true
		report.Verified = true
		return report
	}

	raw, ok := c.loadHeartbeatsForStagingCheck(ctx, candidateFP, &report)
	if !ok {
		return report
	}
	selfPresent, ok := c.processStagingHeartbeats(ctx, raw, candidateFP, &report)
	if !ok {
		return report
	}

	sort.Strings(report.LiveReplicas)
	sort.Strings(report.StagedReplicas)
	sort.Strings(report.MissingReplicas)
	if len(report.LiveReplicas) == 0 || !selfPresent {
		slog.ErrorContext(ctx, "KEK staging check could not observe fresh self replica heartbeat in Redis; failing closed",
			slog.String("component", "vault"),
			slog.String("replica_id", c.replicaID),
			slog.Int("live_replicas", len(report.LiveReplicas)),
		)
		report.AllStaged = false
		report.Verified = false
		report.CheckError = "self_replica_heartbeat_missing"
		return report
	}
	report.AllStaged = len(report.MissingReplicas) == 0
	report.Verified = true
	return report
}

func (c *KEKCoordinator) loadHeartbeatsForStagingCheck(ctx context.Context, candidateFP string, report *KEKStagingReport) (map[string]string, bool) {
	if err := c.publishHeartbeat(ctx); err != nil {
		slog.ErrorContext(ctx, "KEK staging check failed to publish self replica heartbeat to Redis; failing closed",
			slog.String("component", "vault"),
			slog.String("replica_id", c.replicaID),
			slog.String("candidate_fingerprint", candidateFP),
			slog.String("error", err.Error()),
		)
		markStagingHeartbeatUnavailable(c.replicaID, report)
		return nil, false
	}
	raw, err := c.redis.Client().HGetAll(ctx, kekHeartbeatHashKey).Result()
	if err != nil {
		slog.ErrorContext(ctx, "KEK staging check failed to read replica heartbeats from Redis; failing closed",
			slog.String("component", "vault"),
			slog.String("replica_id", c.replicaID),
			slog.String("candidate_fingerprint", candidateFP),
			slog.String("error", err.Error()),
		)
		markStagingHeartbeatUnavailable(c.replicaID, report)
		return nil, false
	}
	return raw, true
}

func markStagingHeartbeatUnavailable(replicaID string, report *KEKStagingReport) {
	report.LiveReplicas = []string{replicaID}
	report.StagedReplicas = []string{replicaID}
	report.AllStaged = false
	report.Verified = false
	report.CheckError = "replica_heartbeats_unavailable"
}

func (c *KEKCoordinator) processStagingHeartbeats(ctx context.Context, raw map[string]string, candidateFP string, report *KEKStagingReport) (bool, bool) {
	now := time.Now().UTC()
	cutoff := now.Add(-kekHeartbeatTTL)
	futureLimit := now.Add(kekHeartbeatPeriod)
	selfPresent := false

	for field, payload := range raw {
		var hb KEKReplicaHeartbeat
		if err := json.Unmarshal([]byte(payload), &hb); err != nil {
			slog.ErrorContext(ctx, "KEK staging check encountered corrupt replica heartbeat payload; failing closed",
				slog.String("component", "vault"),
				slog.String("replica_id", c.replicaID),
				slog.String("heartbeat_field", field),
				slog.String("error", err.Error()),
			)
			report.AllStaged = false
			report.Verified = false
			report.CheckError = "corrupt_replica_heartbeat"
			return false, false
		}
		if hb.UpdatedAt.IsZero() || hb.UpdatedAt.Before(cutoff) || hb.UpdatedAt.After(futureLimit) {
			_ = c.redis.Client().HDel(ctx, kekHeartbeatHashKey, field).Err()
			continue
		}
		if field == c.replicaID && hb.ReplicaID != "" && hb.ReplicaID != c.replicaID {
			report.AllStaged = false
			report.Verified = false
			report.CheckError = "self_replica_heartbeat_mismatch"
			return false, false
		}
		rid := hb.ReplicaID
		if rid == "" {
			rid = field
		}
		if rid == c.replicaID {
			selfPresent = true
		}
		report.LiveReplicas = append(report.LiveReplicas, rid)
		// The initiating replica itself promotes candidateFP in-memory atomically with
		// the DB re-wrap; all sibling replicas MUST have staged candidateFP in
		// previous_master_encryption_keys (or already hold it as primary).
		if rid == c.replicaID || containsFP(hb.KnownFPs, candidateFP) || hb.PrimaryFP == candidateFP {
			report.StagedReplicas = append(report.StagedReplicas, rid)
		} else {
			report.MissingReplicas = append(report.MissingReplicas, rid)
		}
	}
	return selfPresent, true
}

func (c *KEKCoordinator) publishHeartbeat(ctx context.Context) error {
	if c == nil || c.vault == nil || c.redis == nil || c.redis.Client() == nil {
		return nil
	}
	hb := KEKReplicaHeartbeat{
		ReplicaID: c.replicaID,
		PrimaryFP: c.vault.Fingerprint(),
		KnownFPs:  c.vault.KnownFingerprints(),
		UpdatedAt: time.Now().UTC(),
	}
	b, err := json.Marshal(hb)
	if err != nil {
		return err
	}
	hbCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	return c.redis.Client().HSet(hbCtx, kekHeartbeatHashKey, c.replicaID, string(b)).Err()
}

func (c *KEKCoordinator) syncFromAuthoritativeState(ctx context.Context) {
	if c == nil || c.vault == nil || c.repo == nil {
		return
	}
	pollCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	state, err := c.repo.GetKEKState(pollCtx)
	if err != nil || state == nil || strings.TrimSpace(state.ActiveFingerprint) == "" {
		return
	}
	if state.ActiveFingerprint != c.vault.Fingerprint() {
		c.HandleRotationEvent(ctx, state.ActiveFingerprint)
	} else {
		c.degraded.Store(false)
	}
}

func containsFP(list []string, target string) bool {
	return slices.Contains(list, target)
}

// RecordAuthoritativeKEKState persists the newly active KEK fingerprint in storage when supported.
func RecordAuthoritativeKEKState(ctx context.Context, ksRepo storage.KEKStateRepository, activeFP, rotatedBy string) (*domain.KEKState, error) {
	if ksRepo == nil {
		return &domain.KEKState{ActiveFingerprint: activeFP, Version: 1, RotatedAt: time.Now().UTC(), RotatedBy: rotatedBy}, nil
	}
	return ksRepo.UpsertKEKState(ctx, activeFP, rotatedBy)
}
