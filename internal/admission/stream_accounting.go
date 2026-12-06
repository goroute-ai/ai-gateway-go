package admission

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/finops"
	"github.com/goroute-ai/ai-gateway-go/internal/logger"
	"github.com/goroute-ai/ai-gateway-go/internal/observability"
	"github.com/goroute-ai/ai-gateway-go/internal/router"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

const (
	streamAccountingOpTimeout        = 2 * time.Second
	streamAccountingHeartbeatEvery   = 30 * time.Second
	streamAccountingStaleAge         = 5 * time.Minute
	streamAccountingPruneInterval    = 15 * time.Minute
	streamAccountingTerminalRetain   = 7 * 24 * time.Hour
	streamAccountingAbandonedErrCode = "stream_accounting_abandoned"
)

// StreamAccountingTracker tracks an in-flight streaming request so crashes or
// disconnects settle conservatively and exactly once.
type StreamAccountingTracker struct {
	svc       *Service
	repo      storage.StreamAccountingRepository
	session   *domain.StreamAccountingSession
	mu        sync.Mutex
	terminal  bool
	updateErr error

	lastTouch      time.Time
	heartbeatEvery time.Duration
	now            func() time.Time
}

// NewStreamAccountingTracker constructs a tracker with custom cadence/clock (primarily for tests).
func NewStreamAccountingTracker(
	svc *Service,
	repo storage.StreamAccountingRepository,
	session *domain.StreamAccountingSession,
	lastTouch time.Time,
	heartbeatEvery time.Duration,
	now func() time.Time,
) *StreamAccountingTracker {
	if now == nil {
		now = time.Now
	}
	if heartbeatEvery <= 0 {
		heartbeatEvery = streamAccountingHeartbeatEvery
	}
	return &StreamAccountingTracker{
		svc:            svc,
		repo:           repo,
		session:        session,
		lastTouch:      lastTouch,
		heartbeatEvery: heartbeatEvery,
		now:            now,
	}
}

// SetNow overrides the tracker's wall clock (intended for deterministic tests).
func (t *StreamAccountingTracker) SetNow(fn func() time.Time) {
	if t == nil {
		return
	}
	t.mu.Lock()
	t.now = fn
	t.mu.Unlock()
}

// StreamSettlementIDFor reuses the quota admission settlement identity (so
// Redis spend reconciliation and the durable outbox share one idempotency key)
// or derives a stable 36-character UUID from requestID.
func StreamSettlementIDFor(ctx context.Context, requestID string) string {
	if state := RequestQuotaStateFromContext(ctx); state != nil && state.SettlementID != "" && state.SettlementRequestID == requestID {
		return state.SettlementID
	}
	return uuid.NewSHA1(uuid.NameSpaceOID, []byte(requestID)).String()
}

// StreamRecoveryEventID builds a compact deterministic outbox identity for an
// abandoned stream so recovery retries remain idempotent without overflowing
// ledger columns.
func StreamRecoveryEventID(session *domain.StreamAccountingSession) string {
	base := strings.TrimSpace(session.SettlementID)
	if base == "" {
		base = uuid.NewSHA1(uuid.NameSpaceOID, []byte(session.RequestID)).String()
	}
	return base + ":rec"
}

// RecordStreamSettlement enqueues exactly the net delta produced by an
// authoritative stream settlement. Already-settled streams are never billed
// again, and adjustment events carry the original settlement identity plus an
// ":adj" suffix so Redis idempotency does not collapse the delta into the
// recovered reservation charge.
func (s *Service) RecordStreamSettlement(ctx context.Context, settlement domain.StreamSettlement, ev domain.SpendEvent) error {
	if s == nil || s.deps.SpendWorker == nil || settlement.Action == domain.StreamSettlementAlreadySettled {
		return nil
	}
	ev.ID = settlement.SettlementID
	ev.CostMicros = settlement.DeltaMicros
	return s.deps.SpendWorker.Record(ctx, ev)
}

// StartStreamAccounting persists the start record for a streaming request and
// returns a tracker, or nil if stream accounting is unavailable.
func (s *Service) StartStreamAccounting(ctx context.Context, idCtx *domain.IdentityContext, requestID, endpoint, model string, estTokens int) *StreamAccountingTracker {
	repo := s.capabilities().StreamAccounting
	if repo == nil {
		return nil
	}
	session := &domain.StreamAccountingSession{
		RequestID:         requestID,
		Endpoint:          endpoint,
		RequestedModel:    model,
		Status:            domain.StreamAccountingStarted,
		ReservationTokens: estTokens,
		SettlementID:      StreamSettlementIDFor(ctx, requestID),
	}
	if idCtx != nil {
		session.OrgID = idCtx.OrgID
		session.TeamID = idCtx.TeamID
		session.UserID = idCtx.UserID
		session.VirtualKeyID = idCtx.VirtualKeyID
	}
	if session.RequestID == "" || session.OrgID == "" {
		return nil
	}
	session.CostMicros = s.EstimateInputCostMicros(session.OrgID, model, nil, estTokens)
	opCtx, cancel := context.WithTimeout(ctx, streamAccountingOpTimeout)
	defer cancel()
	if err := repo.StartStreamAccounting(opCtx, session); err != nil {
		logger.WarnContext(ctx, "failed to persist stream accounting start", "component", "finops", "request_id", requestID, "error", err)
		return nil
	}
	return NewStreamAccountingTracker(s, repo, session, time.Now().UTC(), streamAccountingHeartbeatEvery, time.Now)
}

// RequireStreamAccounting starts stream accounting or returns a 503 GatewayError.
func (s *Service) RequireStreamAccounting(ctx context.Context, idCtx *domain.IdentityContext, requestID, endpoint, model string, estTokens int) (*StreamAccountingTracker, error) {
	tracker := s.StartStreamAccounting(ctx, idCtx, requestID, endpoint, model, estTokens)
	if tracker == nil {
		return nil, &domain.GatewayError{
			StatusCode: http.StatusServiceUnavailable,
			Type:       domain.ErrorTypeServer,
			Code:       "stream_accounting_unavailable",
			Message:    "Unable to persist streaming request start",
		}
	}
	return tracker, nil
}

// StreamAccountingRecoveryLoop periodically recovers abandoned streams and
// prunes aged terminal stream sessions until ctx is canceled.
func (s *Service) StreamAccountingRecoveryLoop(ctx context.Context) {
	if s.capabilities().StreamAccounting == nil {
		return
	}
	s.RecoverAbandonedStreamAccounting(ctx)
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	pruneTicker := time.NewTicker(streamAccountingPruneInterval)
	defer pruneTicker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.RecoverAbandonedStreamAccounting(ctx)
		case <-pruneTicker.C:
			s.PruneTerminalStreamAccountingSessions(ctx)
		}
	}
}

// PruneTerminalStreamAccountingSessions deletes terminal sessions older than the retention window.
func (s *Service) PruneTerminalStreamAccountingSessions(ctx context.Context) {
	repo := s.capabilities().StreamAccounting
	if repo == nil {
		return
	}
	opCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if _, err := repo.PruneTerminalStreamAccountingSessionsBefore(opCtx, time.Now().UTC().Add(-streamAccountingTerminalRetain)); err != nil && ctx.Err() == nil {
		logger.WarnContext(ctx, "stream accounting retention prune failed", "component", "finops", "error", err)
	}
}

// RecoverAbandonedStreamAccounting claims stale stream sessions and settles
// them conservatively using their input reservation cost.
func (s *Service) RecoverAbandonedStreamAccounting(ctx context.Context) {
	s.RecoverAbandonedStreamAccountingBefore(ctx, time.Now().UTC().Add(-streamAccountingStaleAge))
}

// RecoverAbandonedStreamAccountingBefore claims stream sessions older than
// olderThan and records idempotent recovery spend events before marking them abandoned.
func (s *Service) RecoverAbandonedStreamAccountingBefore(ctx context.Context, olderThan time.Time) {
	repo := s.capabilities().StreamAccounting
	if repo == nil {
		return
	}
	opCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	sessions, err := repo.ClaimStaleStreamAccountingSessions(opCtx, olderThan, 100)
	if err != nil {
		logger.WarnContext(ctx, "stream accounting abandonment claim failed", "component", "finops", "error", err)
		return
	}
	for _, session := range sessions {
		s.recoverSingleAbandonedStream(ctx, opCtx, repo, session)
	}
}

func (s *Service) recoverSingleAbandonedStream(
	ctx, opCtx context.Context,
	repo storage.StreamAccountingRepository,
	session *domain.StreamAccountingSession,
) {
	if session == nil || s.deps.SpendWorker == nil {
		return
	}
	usage := domain.TokenUsage{PromptTokens: session.ReservationTokens, TotalTokens: session.ReservationTokens}
	costMicros := session.CostMicros
	if costMicros <= 0 && session.ReservationTokens > 0 {
		costMicros = s.EstimateInputCostMicros(session.OrgID, session.RequestedModel, nil, session.ReservationTokens)
	}
	pricingStatus := domain.PricingStatusVerified
	if costMicros <= 0 {
		pricingStatus = domain.PricingStatusUnrecorded
	}
	event := domain.SpendEvent{
		ID:             StreamRecoveryEventID(session),
		RequestID:      session.RequestID,
		OrgID:          session.OrgID,
		TeamID:         session.TeamID,
		UserID:         session.UserID,
		VirtualKeyID:   session.VirtualKeyID,
		Endpoint:       session.Endpoint,
		RequestedModel: session.RequestedModel,
		Provider:       session.Provider,
		DeploymentID:   session.WinningDeploymentID,
		PricingStatus:  pricingStatus,
		Usage:          usage,
		CostMicros:     costMicros,
		StatusCode:     http.StatusServiceUnavailable,
		IsStream:       true,
		ErrorMessage:   streamAccountingAbandonedErrCode,
		CreatedAt:      time.Now().UTC(),
	}
	if err := s.deps.SpendWorker.Record(opCtx, event); err != nil {
		logger.ErrorContext(ctx, "failed to persist abandoned stream accounting event; leaving session open for retry", "component", "finops", "request_id", session.RequestID, "error", err)
		return
	}
	abandoned := *session
	abandoned.Status = domain.StreamAccountingAbandoned
	abandoned.Usage = usage
	abandoned.CostMicros = costMicros
	abandoned.StatusCode = http.StatusServiceUnavailable
	abandoned.ErrorCode = streamAccountingAbandonedErrCode
	if _, err := repo.SettleStreamAccounting(opCtx, &abandoned); err != nil {
		logger.WarnContext(ctx, "failed to mark recovered stream accounting session abandoned", "component", "finops", "request_id", session.RequestID, "error", err)
		return
	}
	if s.deps.Collector != nil {
		s.deps.Collector.Record(observability.RequestObservation{
			Provider:     string(session.Provider),
			DeploymentID: session.WinningDeploymentID,
			Model:        session.RequestedModel,
			StatusCode:   http.StatusServiceUnavailable,
			PromptTokens: usage.PromptTokens,
			CostMicros:   costMicros,
		})
	}
	logger.WarnContext(ctx, "recovered abandoned streaming request with conservative reservation accounting",
		"component", "finops",
		"request_id", session.RequestID,
		"reservation_tokens", session.ReservationTokens,
		"cost_micros", costMicros,
		"pricing_status", pricingStatus,
	)
}

// StreamAccountingStatusCode maps a streaming context/error pair to an HTTP status code.
func StreamAccountingStatusCode(ctx context.Context, err error) int {
	if err == nil {
		return http.StatusOK
	}
	if ctx != nil && ctx.Err() != nil {
		return 499
	}
	if gatewayErr, ok := errors.AsType[*domain.GatewayError](err); ok && gatewayErr.StatusCode > 0 {
		return gatewayErr.StatusCode
	}
	return http.StatusBadGateway
}

// Select records the selected deployment and refines the estimated input cost on disk.
func (t *StreamAccountingTracker) Select(dep *domain.Deployment) {
	if t == nil || dep == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.terminal || t.updateErr != nil {
		return
	}
	t.session.WinningDeploymentID = dep.ID
	if !slices.Contains(t.session.CandidateDeploymentIDs, dep.ID) {
		t.session.CandidateDeploymentIDs = append(t.session.CandidateDeploymentIDs, dep.ID)
	}
	if dep.GlobalModel != nil {
		t.session.Provider = dep.GlobalModel.Provider
		if t.svc != nil && t.session.ReservationTokens > 0 {
			if est := t.svc.EstimateInputCostMicros(t.session.OrgID, t.session.RequestedModel, dep.GlobalModel, t.session.ReservationTokens); est > 0 {
				t.session.CostMicros = est
			}
		}
	}
	opCtx, cancel := context.WithTimeout(context.Background(), streamAccountingOpTimeout)
	defer cancel()
	if err := t.repo.UpdateStreamAccounting(opCtx, t.session); err != nil {
		t.updateErr = err
	}
}

// Err returns any persistence error observed while updating the stream session.
func (t *StreamAccountingTracker) Err() error {
	if t == nil {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.updateErr
}

func (t *StreamAccountingTracker) applyFinalMetaAndCost(meta *router.ExecutionMeta) {
	var primaryGM *domain.GlobalModel
	if meta != nil && meta.WinningDeployment != nil {
		t.session.WinningDeploymentID = meta.WinningDeployment.ID
		if !slices.Contains(t.session.CandidateDeploymentIDs, meta.WinningDeployment.ID) {
			t.session.CandidateDeploymentIDs = append(t.session.CandidateDeploymentIDs, meta.WinningDeployment.ID)
		}
		primaryGM = meta.WinningDeployment.GlobalModel
		if primaryGM != nil {
			t.session.Provider = primaryGM.Provider
		}
	}
	primaryCost, _ := domain.SanitizeCostMicros(finops.CalculateCostMicros(primaryGM, t.session.Usage))
	if primaryCost == 0 && primaryGM == nil && t.svc != nil && t.session.Usage.PromptTokens > 0 {
		primaryCost = t.svc.EstimateInputCostMicros(t.session.OrgID, t.session.RequestedModel, nil, t.session.Usage.PromptTokens)
	}
	extra := AggregateAdditionalBillableAttempts(meta)
	for _, item := range extra.Items {
		if item.Attempt.DeploymentID != "" && !slices.Contains(t.session.CandidateDeploymentIDs, item.Attempt.DeploymentID) {
			t.session.CandidateDeploymentIDs = append(t.session.CandidateDeploymentIDs, item.Attempt.DeploymentID)
		}
	}
	t.session.Usage.PromptTokens += extra.PromptTokens
	t.session.Usage.CompletionTokens += extra.CompletionTokens
	t.session.Usage.TotalTokens = t.session.Usage.PromptTokens + t.session.Usage.CompletionTokens
	t.session.CostMicros = domain.AddSafeMicroDollars(primaryCost, extra.CostMicros)
}

// Finish settles the tracked stream session exactly once and returns the
// authoritative StreamSettlement delta.
func (t *StreamAccountingTracker) Finish(usage *domain.TokenUsage, meta *router.ExecutionMeta, statusCode int, streamErr error) (domain.StreamSettlement, error) {
	if t == nil {
		return domain.StreamSettlement{Action: domain.StreamSettlementAlreadySettled}, nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.terminal {
		return domain.StreamSettlement{Action: domain.StreamSettlementAlreadySettled}, t.updateErr
	}
	t.terminal = true
	if t.updateErr != nil {
		return domain.StreamSettlement{}, t.updateErr
	}
	if usage != nil {
		t.session.Usage = *usage
	}
	t.applyFinalMetaAndCost(meta)
	if strings.TrimSpace(t.session.SettlementID) == "" {
		t.session.SettlementID = t.session.RequestID
	}
	t.session.Status = domain.StreamAccountingSettled
	t.session.StatusCode = statusCode
	if streamErr != nil {
		t.session.ErrorCode = "stream_failed"
		if gatewayErr, ok := errors.AsType[*domain.GatewayError](streamErr); ok && gatewayErr.Code != "" {
			t.session.ErrorCode = gatewayErr.Code
		}
	}
	opCtx, cancel := context.WithTimeout(context.Background(), streamAccountingOpTimeout)
	defer cancel()
	return t.repo.SettleStreamAccounting(opCtx, t.session)
}

// Heartbeat refreshes the persisted stream session at a bounded cadence so
// long-lived streams are never mistaken for abandoned sessions by the sweeper.
func (t *StreamAccountingTracker) Heartbeat() {
	if t == nil || t.repo == nil {
		return
	}
	t.mu.Lock()
	if t.terminal {
		t.mu.Unlock()
		return
	}
	nowFn := t.now
	if nowFn == nil {
		nowFn = time.Now
	}
	now := nowFn().UTC()
	interval := t.heartbeatEvery
	if interval <= 0 {
		interval = streamAccountingHeartbeatEvery
	}
	if !t.lastTouch.IsZero() && now.Sub(t.lastTouch) < interval {
		t.mu.Unlock()
		return
	}
	t.lastTouch = now
	requestID := t.session.RequestID
	t.mu.Unlock()

	opCtx, cancel := context.WithTimeout(context.Background(), streamAccountingOpTimeout)
	defer cancel()
	if err := t.repo.TouchStreamAccountingSession(opCtx, requestID, now); err != nil {
		logger.WarnContext(context.Background(), "stream accounting heartbeat failed", "component", "finops", "request_id", requestID, "error", err)
	}
}
