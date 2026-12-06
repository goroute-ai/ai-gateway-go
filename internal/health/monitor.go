package health

import (
	"context"
	"errors"
	"log/slog"
	"math/rand/v2"
	"sort"
	"sync"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/adapter"
	"github.com/goroute-ai/ai-gateway-go/internal/auth"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/logger"
)

// HealthState represents the active probe health of a deployment.
type HealthState string

const (
	StateHealthy   HealthState = "healthy"
	StateDegraded  HealthState = "degraded"
	StateUnhealthy HealthState = "unhealthy"
)

const (
	defaultMaxConcurrentProbes = 8
	defaultProbeJitter         = 250 * time.Millisecond
	defaultDBWriteTimeout      = 5 * time.Second
	defaultReportTTL           = 15 * time.Minute
	defaultCleanupInterval     = 5 * time.Minute
)

// DeploymentHealthReport captures the active health check status of a deployment.
type DeploymentHealthReport struct {
	DeploymentID        string      `json:"deployment_id"`
	DeploymentName      string      `json:"deployment_name"`
	Provider            string      `json:"provider"`
	Model               string      `json:"model"`
	Status              HealthState `json:"status"`
	ConsecutiveFailures int         `json:"consecutive_failures"`
	ProbeLatencyMs      int64       `json:"probe_latency_ms"`
	LastError           string      `json:"last_error,omitempty"`
	LastCheckedAt       time.Time   `json:"last_checked_at"`
}

// MonitorStore is the narrow storage contract required by Monitor.
type MonitorStore interface {
	ListAllDeployments(ctx context.Context) ([]*domain.Deployment, error)
	UpdateDeploymentStatus(ctx context.Context, id string, status domain.DeploymentStatus) error
}

// Monitor executes active background health probes against configured deployments
// so unhealthy upstreams are detected and isolated before receiving live inference traffic.
type Monitor struct {
	repo         MonitorStore
	registry     *adapter.Registry
	vault        *auth.Vault
	interval     time.Duration
	probeTimeout time.Duration
	mu           sync.RWMutex
	reports      map[string]*DeploymentHealthReport
	stopCh       chan struct{}
	stopOnce     sync.Once

	runCtx      context.Context
	runCancel   context.CancelFunc
	probeWG     sync.WaitGroup
	probeSlots  chan struct{}
	lifecycleMu sync.Mutex
	stopped     bool

	probeJitter    time.Duration
	dbWriteTimeout time.Duration
	reportTTL      time.Duration
	cleanupEvery   time.Duration
}

// NewMonitor creates an active health Monitor that periodically probes configured deployments.
func NewMonitor(repo MonitorStore, registry *adapter.Registry, vault *auth.Vault, interval, probeTimeout time.Duration) *Monitor {
	if interval <= 0 {
		interval = 30 * time.Second
	}
	if probeTimeout <= 0 {
		probeTimeout = 5 * time.Second
	}
	runCtx, runCancel := context.WithCancel(context.Background())
	return &Monitor{
		repo:           repo,
		registry:       registry,
		vault:          vault,
		interval:       interval,
		probeTimeout:   probeTimeout,
		reports:        make(map[string]*DeploymentHealthReport),
		stopCh:         make(chan struct{}),
		runCtx:         runCtx,
		runCancel:      runCancel,
		probeSlots:     make(chan struct{}, defaultMaxConcurrentProbes),
		probeJitter:    defaultProbeJitter,
		dbWriteTimeout: defaultDBWriteTimeout,
		reportTTL:      defaultReportTTL,
		cleanupEvery:   defaultCleanupInterval,
	}
}

// Start begins periodic background health probing until ctx is canceled or Stop is called.
func (m *Monitor) Start(ctx context.Context) {
	if m == nil {
		return
	}
	ticker := time.NewTicker(m.interval)
	cleanup := time.NewTicker(m.cleanupInterval())
	go func() {
		defer ticker.Stop()
		defer cleanup.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-m.stopCh:
				return
			case <-ticker.C:
				_, _ = m.ProbeAllNow(ctx)
			case <-cleanup.C:
				m.PruneStale(m.reportTTL)
			}
		}
	}()
}

func (m *Monitor) cleanupInterval() time.Duration {
	if m.cleanupEvery <= 0 {
		return defaultCleanupInterval
	}
	return m.cleanupEvery
}

// Stop terminates the background health probing goroutine. It cancels any
// in-flight probe sweep and waits for it to release its resources, bounded by
// the configured probe and database-write timeouts so shutdown cannot hang.
func (m *Monitor) Stop() {
	if m == nil {
		return
	}
	m.stopOnce.Do(func() {
		m.lifecycleMu.Lock()
		m.stopped = true
		close(m.stopCh)
		m.runCancel()
		m.lifecycleMu.Unlock()
	})

	done := make(chan struct{})
	go func() {
		m.probeWG.Wait()
		close(done)
	}()

	wait := m.probeTimeout + m.dbWriteTimeout
	if wait <= 0 {
		wait = 10 * time.Second
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
		logger.Warn("Health monitor shutdown timed out waiting for probe sweep",
			slog.String("component", "health_monitor"),
			slog.Duration("timeout", wait),
		)
	}
}

// IsHealthy returns false if active background probing has marked the deployment unhealthy.
// Deployments that have not yet been probed default to healthy.
func (m *Monitor) IsHealthy(depID string) bool {
	return m.IsHealthyWithMaxAge(depID, 0)
}

// IsHealthyWithMaxAge reports whether a deployment is considered healthy, treating
// unhealthy probe reports older than maxAge as expired so a deployment is not
// permanently quarantined by a stale probe. When maxAge <= 0, no staleness
// expiration is applied. Nil monitors and unprobed deployments default to healthy.
func (m *Monitor) IsHealthyWithMaxAge(depID string, maxAge time.Duration) bool {
	if m == nil {
		return true
	}
	m.mu.RLock()
	rep, ok := m.reports[depID]
	if !ok {
		m.mu.RUnlock()
		return true
	}
	status := rep.Status
	lastChecked := rep.LastCheckedAt
	m.mu.RUnlock()
	if status == StateUnhealthy {
		if maxAge > 0 && !lastChecked.IsZero() && time.Since(lastChecked) > maxAge {
			return true
		}
		return false
	}
	return true
}

// ReportAge returns the recorded health state and elapsed duration since the last
// probe for depID, along with whether a report exists.
func (m *Monitor) ReportAge(depID string) (HealthState, time.Duration, bool) {
	if m == nil {
		return "", 0, false
	}
	m.mu.RLock()
	rep, ok := m.reports[depID]
	if !ok {
		m.mu.RUnlock()
		return "", 0, false
	}
	status := rep.Status
	lastChecked := rep.LastCheckedAt
	m.mu.RUnlock()
	var age time.Duration
	if !lastChecked.IsZero() {
		age = time.Since(lastChecked)
		if age < 0 {
			age = 0
		}
	}
	return status, age, true
}

// GetReports returns all deployment health reports sorted by deployment ID.
func (m *Monitor) GetReports() []DeploymentHealthReport {
	if m == nil {
		return nil
	}
	m.mu.RLock()
	out := make([]DeploymentHealthReport, 0, len(m.reports))
	for _, r := range m.reports {
		out = append(out, *r)
	}
	m.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i].DeploymentID < out[j].DeploymentID })
	return out
}

// EvictDeployment drops the in-memory health report for a deleted deployment so
// deleted entities cannot accumulate forever in the monitor.
func (m *Monitor) EvictDeployment(depID string) {
	if m == nil || depID == "" {
		return
	}
	m.mu.Lock()
	delete(m.reports, depID)
	m.mu.Unlock()
}

// PruneStale removes reports whose last successful observation is older than
// maxAge. Reports with a zero LastCheckedAt are retained because they were never
// observed and cannot be aged safely.
func (m *Monitor) PruneStale(maxAge time.Duration) int {
	if m == nil || maxAge <= 0 {
		return 0
	}
	cutoff := time.Now().UTC().Add(-maxAge)
	removed := 0
	m.mu.Lock()
	for id, rep := range m.reports {
		if rep.LastCheckedAt.IsZero() || !rep.LastCheckedAt.Before(cutoff) {
			continue
		}
		delete(m.reports, id)
		removed++
	}
	m.mu.Unlock()
	return removed
}

type credProbeOutcome struct {
	err       error
	latencyMs int64
}

// ProbeAllNow executes an immediate health check sweep across all active deployments.
// Credential probes run concurrently under a bounded semaphore with randomized
// startup jitter, and every sweep is tracked so Stop can cancel and join it.
func (m *Monitor) ProbeAllNow(ctx context.Context) ([]DeploymentHealthReport, error) {
	if m == nil {
		return nil, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := m.runCtx.Err(); err != nil {
		return nil, err
	}

	m.lifecycleMu.Lock()
	if m.stopped {
		m.lifecycleMu.Unlock()
		return nil, context.Canceled
	}
	m.probeWG.Add(1)
	m.lifecycleMu.Unlock()
	defer m.probeWG.Done()

	probeCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	stopCancel := context.AfterFunc(m.runCtx, cancel)
	defer stopCancel()

	deps, err := m.repo.ListAllDeployments(probeCtx)
	if err != nil {
		return nil, err
	}

	now := time.Now().UTC()
	byCredential := make(map[string][]*domain.Deployment)
	for _, dep := range deps {
		if dep == nil || dep.Status == domain.DeploymentStatusDisabled || dep.GlobalModel == nil || dep.Credential == nil {
			continue
		}
		if dep.Credential.ExpiresAt != nil && !now.Before(*dep.Credential.ExpiresAt) {
			m.recordOutcome(dep, 0, &domain.GatewayError{
				StatusCode: 401,
				Code:       "credential_expired",
				Message:    "provider credential has expired",
			})
			continue
		}
		byCredential[dep.CredentialID] = append(byCredential[dep.CredentialID], dep)
	}

	outcomes := make(map[string]credProbeOutcome, len(byCredential))
	var outcomesMu sync.Mutex
	var probes sync.WaitGroup
	for credentialID, group := range byCredential {
		probes.Go(func() {
			if !m.acquireProbeSlot(probeCtx) {
				return
			}
			defer m.releaseProbeSlot()
			if !m.waitProbeJitter(probeCtx) {
				return
			}
			outcome := m.probeCredential(probeCtx, group[0])
			outcomesMu.Lock()
			outcomes[credentialID] = outcome
			outcomesMu.Unlock()
		})
	}
	probes.Wait()

	if err := probeCtx.Err(); err != nil {
		return m.GetReports(), err
	}

	for _, group := range byCredential {
		for _, dep := range group {
			outcome, ok := outcomes[dep.CredentialID]
			if !ok {
				continue
			}
			m.recordOutcome(dep, outcome.latencyMs, outcome.err)
		}
	}

	return m.GetReports(), nil
}

func (m *Monitor) acquireProbeSlot(ctx context.Context) bool {
	select {
	case m.probeSlots <- struct{}{}:
		return true
	case <-ctx.Done():
		return false
	}
}

func (m *Monitor) releaseProbeSlot() {
	select {
	case <-m.probeSlots:
	default:
	}
}

func (m *Monitor) waitProbeJitter(ctx context.Context) bool {
	if m.probeJitter <= 0 {
		return true
	}
	delay := time.Duration(rand.Int64N(int64(m.probeJitter))) //nolint:gosec // Non-cryptographic jitter spreads periodic health probes.
	if delay <= 0 {
		return ctx.Err() == nil
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-timer.C:
		return true
	case <-ctx.Done():
		return false
	}
}

func (m *Monitor) probeCredential(ctx context.Context, dep *domain.Deployment) credProbeOutcome {
	credCopy := *dep.Credential
	if m.vault != nil {
		if dec, err := m.vault.DecryptCredential(&credCopy); err == nil {
			credCopy.DecryptedAPIKey = dec
		}
	}
	adp, err := m.registry.Get(dep.GlobalModel.Provider)
	if err != nil {
		return credProbeOutcome{err: err}
	}
	pCtx, cancel := context.WithTimeout(ctx, m.probeTimeout)
	defer cancel()
	start := time.Now()
	_, pErr := adp.ListModels(pCtx, &credCopy)
	latency := time.Since(start).Milliseconds()
	var gwErr *domain.GatewayError
	if errors.As(pErr, &gwErr) && gwErr.Code == "list_models_unsupported" {
		// Upstream does not support /models listing probe; treat as healthy.
		pErr = nil
	}
	return credProbeOutcome{err: pErr, latencyMs: latency}
}

func (m *Monitor) recordOutcome(dep *domain.Deployment, latencyMs int64, probeErr error) {
	if dep == nil || dep.GlobalModel == nil {
		return
	}
	m.mu.Lock()
	rep, exists := m.reports[dep.ID]
	if !exists {
		rep = &DeploymentHealthReport{
			DeploymentID:   dep.ID,
			DeploymentName: dep.DeploymentName,
			Provider:       string(dep.GlobalModel.Provider),
			Model:          dep.GlobalModel.ModelName,
			Status:         StateHealthy,
		}
		m.reports[dep.ID] = rep
	}

	rep.ProbeLatencyMs = latencyMs
	rep.LastCheckedAt = time.Now().UTC()
	prevStatus := rep.Status

	recovered := false
	failed := false
	if probeErr == nil {
		rep.ConsecutiveFailures = 0
		rep.LastError = ""
		rep.Status = StateHealthy
		recovered = prevStatus != StateHealthy
	} else {
		rep.ConsecutiveFailures++
		rep.LastError = probeErr.Error()
		rep.Status = StateUnhealthy
		failed = prevStatus != StateUnhealthy
	}
	consecutiveFailures := rep.ConsecutiveFailures
	m.mu.Unlock()

	switch {
	case recovered:
		logger.Info("Deployment health probe recovered",
			slog.String("component", "health_monitor"),
			slog.String("deployment_id", dep.ID),
			slog.String("deployment_name", dep.DeploymentName),
			slog.Int64("probe_latency_ms", latencyMs),
		)
	case failed:
		logger.Warn("Deployment health probe failed",
			slog.String("component", "health_monitor"),
			slog.String("deployment_id", dep.ID),
			slog.String("deployment_name", dep.DeploymentName),
			slog.String("error", probeErr.Error()),
			slog.Int("consecutive_failures", consecutiveFailures),
		)
	}

	// Database I/O must never run while the health read lock is held. The
	// transition was captured above; the write is bounded and cancelable by Stop.
	if probeErr == nil && dep.Status == domain.DeploymentStatusCooldown {
		m.updateDeploymentStatus(dep.ID, domain.DeploymentStatusActive)
	}
}

func (m *Monitor) updateDeploymentStatus(depID string, status domain.DeploymentStatus) {
	if m.repo == nil {
		return
	}
	timeout := m.dbWriteTimeout
	if timeout <= 0 {
		timeout = defaultDBWriteTimeout
	}
	ctx, cancel := context.WithTimeout(m.runCtx, timeout)
	defer cancel()
	if err := m.repo.UpdateDeploymentStatus(ctx, depID, status); err != nil {
		logger.Warn("Health monitor deployment status update failed",
			slog.String("component", "health_monitor"),
			slog.String("deployment_id", depID),
			slog.String("status", string(status)),
			slog.String("error", err.Error()),
		)
	}
}
