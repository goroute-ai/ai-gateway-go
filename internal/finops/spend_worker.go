package finops

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/logger"
	"github.com/goroute-ai/ai-gateway-go/internal/observability"
	"github.com/goroute-ai/ai-gateway-go/internal/ratelimit"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

const (
	defaultRedisSettleTimeout = 2 * time.Second
	defaultOutboxRetention    = 24 * time.Hour
	defaultRetentionInterval  = 10 * time.Minute
	defaultRetentionBatchSize = 1000
)

// ErrOutboxBackpressure is returned by Record when the pending spend outbox
// exceeds the configured high-watermark.
var ErrOutboxBackpressure = errors.New("finops spend outbox backpressure limit exceeded")

// ErrSpendEventIdentifierTooLong is returned when an outbox event or request ID
// exceeds the bounded ledger identifier limit.
var ErrSpendEventIdentifierTooLong = errors.New("finops spend event identifier exceeds 128 characters")

// ErrSpendWorkerStopping is returned by Record after Stop has begun so callers
// can distinguish shutdown rejection from backpressure.
var ErrSpendWorkerStopping = errors.New("finops spend worker is stopping")

// DeploymentSpendRecorder settles per-deployment and per-provider spend
// alongside tenant-level FinOps accounting. Settlement must be idempotent for a
// given eventID because the durable outbox retries failed settlements.
type DeploymentSpendRecorder interface {
	RecordSpendEvent(ctx context.Context, event domain.SpendEvent) error
}

// DeploymentBudgetHook is an alias for DeploymentSpendRecorder.
type DeploymentBudgetHook = DeploymentSpendRecorder

// SpendStore is the narrow storage contract required by SpendWorker.
type SpendStore interface {
	EnqueueSpendEvent(ctx context.Context, ev domain.SpendEvent) error
	ClaimSpendEvents(ctx context.Context, limit int, leaseDuration time.Duration) ([]domain.SpendEvent, error)
	MarkSpendEventDelivered(ctx context.Context, id string) error
	RetrySpendEvent(ctx context.Context, id string, lastErr error, nextAttempt time.Time, maxAttempts int) error
	RecordSpendBatch(ctx context.Context, events []domain.SpendEvent) error
	ResetExpiredBudgets(ctx context.Context, now time.Time) (int, error)
}

// SpendWorker commits events to the repository outbox before callers report success,
// then retries ledger delivery from that durable queue.
type SpendWorker struct {
	repo      SpendStore
	limiter   *ratelimit.Limiter
	collector *observability.Collector
	cfg       config.FinOpsConfig
	notify    chan struct{}
	startOnce sync.Once
	stopOnce  sync.Once
	stopCh    chan struct{}
	doneCh    chan struct{}
	started   atomic.Bool
	stopping  atomic.Bool

	stopMu   sync.Mutex
	stopCtx  context.Context
	workerWG sync.WaitGroup

	hookMu               sync.RWMutex
	deploymentBudgetHook DeploymentSpendRecorder
	softBudgetNotifier   *SoftBudgetNotifier

	maxOutboxDepth     int64
	pendingOutboxDepth atomic.Int64
	deadLetterCount    atomic.Int64
	backpressureCount  atomic.Int64
}

// NewSpendWorker creates an asynchronous SpendWorker that drains the durable spend outbox
// into spend_logs and reconciles Redis budget counters.
func NewSpendWorker(repo SpendStore, limiter *ratelimit.Limiter, cfg config.FinOpsConfig) *SpendWorker {
	if cfg.BatchSize <= 0 {
		cfg.BatchSize = 250
	}
	if cfg.FlushInterval <= 0 {
		cfg.FlushInterval = 500 * time.Millisecond
	}
	if cfg.WorkerCount <= 0 {
		cfg.WorkerCount = 1
	}
	if cfg.WorkerCount > 64 {
		cfg.WorkerCount = 64
	}
	return &SpendWorker{
		repo:           repo,
		limiter:        limiter,
		cfg:            cfg,
		notify:         make(chan struct{}, 1),
		stopCh:         make(chan struct{}),
		doneCh:         make(chan struct{}),
		maxOutboxDepth: int64(cfg.ChannelBufferSize),
	}
}

// SetCollector attaches an observability collector for reporting Redis spend drift metrics.
func (sw *SpendWorker) SetCollector(collector *observability.Collector) {
	sw.collector = collector
}

func (sw *SpendWorker) recordStage(stage string, started time.Time) {
	if sw.collector != nil {
		sw.collector.RecordFinOpsStage(stage, time.Since(started))
	}
}

// SetDeploymentSpendRecorder attaches an optional hook that settles per-deployment
// and per-provider spend alongside tenant spend.
func (sw *SpendWorker) SetDeploymentSpendRecorder(recorder DeploymentSpendRecorder) {
	sw.hookMu.Lock()
	sw.deploymentBudgetHook = recorder
	sw.hookMu.Unlock()
}

// SetDeploymentBudgetHook attaches an optional DeploymentBudgetHook.
func (sw *SpendWorker) SetDeploymentBudgetHook(hook DeploymentBudgetHook) {
	sw.SetDeploymentSpendRecorder(hook)
}

// SetSoftBudgetNotifier attaches an optional SoftBudgetNotifier invoked after spend settlement.
func (sw *SpendWorker) SetSoftBudgetNotifier(notifier *SoftBudgetNotifier) {
	sw.hookMu.Lock()
	sw.softBudgetNotifier = notifier
	sw.hookMu.Unlock()
}

func (sw *SpendWorker) getSoftBudgetNotifier() *SoftBudgetNotifier {
	sw.hookMu.RLock()
	notifier := sw.softBudgetNotifier
	sw.hookMu.RUnlock()
	return notifier
}

// SetMaxOutboxDepth configures the pending outbox high-watermark for backpressure.
// A non-positive value disables backpressure rejection.
func (sw *SpendWorker) SetMaxOutboxDepth(limit int64) {
	sw.maxOutboxDepth = limit
}

// OutboxMetrics returns current pending outbox depth, cumulative dead-letter events,
// and cumulative backpressure rejections.
func (sw *SpendWorker) OutboxMetrics() (pendingDepth, deadLetterTotal, backpressureTotal int64) {
	return sw.pendingOutboxDepth.Load(), sw.deadLetterCount.Load(), sw.backpressureCount.Load()
}

// Start launches the configured number of lease-safe batch workers until ctx is
// canceled or Stop is called. Only the first worker runs maintenance cycles.
func (sw *SpendWorker) Start(ctx context.Context) {
	sw.startOnce.Do(func() {
		sw.started.Store(true)
		if observerRepo, ok := sw.repo.(storage.SpendOutboxPoisonObserverRepository); ok && sw.collector != nil {
			observerRepo.SetSpendOutboxPoisonObserver(sw.collector.RecordSpendOutboxPoisonQuarantined)
		}
		if reconciler, ok := sw.repo.(storage.SpendOutboxCapacityReconciler); ok {
			if _, err := reconciler.ReconcileSpendOutboxCapacity(ctx); err != nil {
				logger.Warn("FinOps outbox capacity reconciliation failed", slog.String("component", "finops"), slog.String("error", err.Error()))
			}
		}
		sw.workerWG.Add(sw.cfg.WorkerCount)
		for i := 0; i < sw.cfg.WorkerCount; i++ {
			maintenance := i == 0
			go func() {
				defer sw.workerWG.Done()
				sw.runBatchLoop(ctx, maintenance)
			}()
		}
		go func() {
			sw.workerWG.Wait()
			close(sw.doneCh)
		}()
	})
}

// Record durably commits the event to the repository outbox before returning nil.
// Once Stop has begun, new work is rejected with ErrSpendWorkerStopping.
func (sw *SpendWorker) Record(ctx context.Context, ev domain.SpendEvent) error {
	if sw.stopping.Load() {
		return ErrSpendWorkerStopping
	}
	// Use the atomic capacity gauge only for the concrete repositories. Wrappers
	// may deliberately intercept EnqueueSpendEvent (for fault injection or custom
	// storage), and must continue to observe that call.
	hasDurableBound := false
	switch sw.repo.(type) {
	case *storage.PostgresRepository, *storage.MemoryRepository:
		hasDurableBound = true
	}
	if !hasDurableBound && sw.maxOutboxDepth > 0 && sw.pendingOutboxDepth.Load() >= sw.maxOutboxDepth {
		sw.backpressureCount.Add(1)
		select {
		case sw.notify <- struct{}{}:
		default:
		}
		return ErrOutboxBackpressure
	}
	if ev.ID == "" {
		ev.ID = uuid.NewString()
	}
	if len(ev.ID) > domain.MaxSpendEventIdentifierLen || len(ev.RequestID) > domain.MaxSpendEventIdentifierLen {
		return ErrSpendEventIdentifierTooLong
	}
	if ev.CreatedAt.IsZero() {
		ev.CreatedAt = time.Now().UTC()
	}
	stageStarted := time.Now()
	var enqueueErr error
	switch repo := sw.repo.(type) {
	case *storage.PostgresRepository:
		enqueueErr = repo.EnqueueSpendEventBounded(ctx, ev, sw.maxOutboxDepth)
	case *storage.MemoryRepository:
		enqueueErr = repo.EnqueueSpendEventBounded(ctx, ev, sw.maxOutboxDepth)
	default:
		enqueueErr = sw.repo.EnqueueSpendEvent(ctx, ev)
	}
	sw.recordStage("outbox_insert", stageStarted)
	if errors.Is(enqueueErr, storage.ErrSpendOutboxCapacity) {
		sw.backpressureCount.Add(1)
		select {
		case sw.notify <- struct{}{}:
		default:
		}
		return ErrOutboxBackpressure
	}
	if enqueueErr != nil {
		logger.Error("Failed to persist FinOps spend outbox event", slog.String("component", "finops"), slog.String("event_id", ev.ID), slog.String("error", enqueueErr.Error()))
		return enqueueErr
	}
	sw.pendingOutboxDepth.Add(1)

	// Best-effort immediate deployment settlement keeps budget visibility fresh;
	// the event receipt makes the durable outbox replay a no-op when this succeeds.
	sw.hookMu.RLock()
	hook := sw.deploymentBudgetHook
	sw.hookMu.RUnlock()
	if hook != nil && (ev.DeploymentID != "" || ev.Provider != "") {
		hookCtx, cancel := context.WithTimeout(context.Background(), defaultRedisSettleTimeout)
		stageStarted := time.Now()
		settleEvent := ev
		settleEvent.CostMicros = max(ev.CostMicros, int64(0))
		hookErr := hook.RecordSpendEvent(hookCtx, settleEvent)
		sw.recordStage("deployment_settlement", stageStarted)
		cancel()
		if hookErr != nil {
			logger.Warn("Immediate deployment spend settlement failed; outbox will retry", slog.String("component", "finops"), slog.String("event_id", ev.ID), slog.String("error", hookErr.Error()))
		}
	}

	// When the request path already proved settlement for this event, leave the
	// remaining reconciliation to the durable outbox worker.
	if sw.limiter != nil && ev.SettlementID == "" && (ev.CostMicros != 0 || ev.RequestID != "") {
		redisCtx, cancel := context.WithTimeout(context.Background(), defaultRedisSettleTimeout)
		defer cancel()
		stageStarted := time.Now()
		settleErr := sw.limiter.RecordSpendIncrementForUserEvent(redisCtx, ev.ID, ev.RequestID, ev.VirtualKeyID, ev.TeamID, ev.UserID, ev.OrgID, ev.CostMicros)
		sw.recordStage("redis_settlement", stageStarted)
		if settleErr != nil {
			logger.Warn("Immediate Redis spend settlement failed; outbox will retry", slog.String("component", "finops"), slog.String("event_id", ev.ID), slog.String("error", settleErr.Error()))
		}
	}
	select {
	case sw.notify <- struct{}{}:
	default:
	}
	return nil
}

// FlushNow synchronously processes one batch of pending outbox spend events.
func (sw *SpendWorker) FlushNow(ctx context.Context) error { return sw.process(ctx) }

// PruneDeliveredOutbox deletes delivered outbox rows older than olderThan.
func (sw *SpendWorker) PruneDeliveredOutbox(ctx context.Context, olderThan time.Time, limit int) (int64, error) {
	maint, ok := sw.repo.(storage.SpendOutboxMaintenanceRepository)
	if !ok {
		return 0, nil
	}
	return maint.PruneDeliveredSpendEvents(ctx, olderThan, limit)
}

// Stop stops admission, performs the final flush under a bounded derived
// deadline, and waits for the worker to exit or ctx to expire.
func (sw *SpendWorker) Stop(ctx context.Context) error {
	if sw == nil {
		return nil
	}
	if ctx == nil {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
	}
	sw.stopping.Store(true)
	sw.stopMu.Lock()
	sw.stopCtx = ctx
	sw.stopMu.Unlock()
	sw.stopOnce.Do(func() { close(sw.stopCh) })

	if !sw.started.Load() {
		return nil
	}

	select {
	case <-sw.doneCh:
		if notifier := sw.getSoftBudgetNotifier(); notifier != nil {
			_ = notifier.Wait(ctx)
		}
		return ctx.Err()
	case <-ctx.Done():
		return ctx.Err()
	}
}

// finalFlushContext derives a bounded context for the final outbox flush. When
// Stop supplied a deadline it is reused; otherwise a bounded context detached
// from the canceled loop context is used so the flush cannot run forever.
func (sw *SpendWorker) finalFlushContext(fallback context.Context) (context.Context, context.CancelFunc) {
	sw.stopMu.Lock()
	ctx := sw.stopCtx
	sw.stopMu.Unlock()
	if ctx != nil {
		return ctx, func() {}
	}
	return context.WithTimeout(context.WithoutCancel(fallback), 15*time.Second)
}

func (sw *SpendWorker) runBatchLoop(ctx context.Context, maintenance bool) {
	ticker := time.NewTicker(sw.cfg.FlushInterval)
	defer ticker.Stop()
	var resetC, retentionC <-chan time.Time
	if maintenance {
		resetTicker := time.NewTicker(time.Minute)
		defer resetTicker.Stop()
		retentionTicker := time.NewTicker(defaultRetentionInterval)
		defer retentionTicker.Stop()
		resetC = resetTicker.C
		retentionC = retentionTicker.C
	}
	for {
		select {
		case <-ctx.Done():
			finalCtx, cancel := sw.finalFlushContext(ctx)
			if err := sw.process(finalCtx); err != nil {
				logger.Warn("FinOps final flush did not complete", slog.String("component", "finops"), slog.String("error", err.Error()))
			}
			cancel()
			return
		case <-sw.stopCh:
			finalCtx, cancel := sw.finalFlushContext(ctx)
			if err := sw.process(finalCtx); err != nil {
				logger.Warn("FinOps final flush did not complete", slog.String("component", "finops"), slog.String("error", err.Error()))
			}
			cancel()
			return
		case <-sw.notify:
			if err := sw.process(ctx); err != nil {
				logger.Warn("FinOps outbox delivery will retry", slog.String("component", "finops"), slog.String("error", err.Error()))
			}
		case <-ticker.C:
			if err := sw.process(ctx); err != nil {
				logger.Warn("FinOps outbox delivery will retry", slog.String("component", "finops"), slog.String("error", err.Error()))
			}
		case <-resetC:
			if count, err := sw.ResetExpiredBudgetsNow(ctx, time.Now().UTC()); err != nil {
				logger.Error("FinOps budget reset cycle failed", slog.String("component", "finops"), slog.String("error", err.Error()))
			} else if count > 0 {
				logger.Info("FinOps expired budgets reset", slog.String("component", "finops"), slog.Int("count", count))
			}
		case <-retentionC:
			if pruned, err := sw.PruneDeliveredOutbox(ctx, time.Now().UTC().Add(-defaultOutboxRetention), defaultRetentionBatchSize); err != nil {
				logger.Warn("FinOps outbox retention cleanup failed", slog.String("component", "finops"), slog.String("error", err.Error()))
			} else if pruned > 0 {
				logger.Info("FinOps delivered outbox rows pruned", slog.String("component", "finops"), slog.Int64("pruned", pruned))
			}
		}
	}
}

// ResetExpiredBudgetsNow resets expired budgets in the repository and clears
// the corresponding live Redis spend counters when a limiter is configured.
func (sw *SpendWorker) ResetExpiredBudgetsNow(ctx context.Context, now time.Time) (int, error) {
	resetCount := 0
	if withIDs, ok := sw.repo.(storage.BudgetResetWithIDsRepository); ok {
		res, err := withIDs.ResetExpiredBudgetsWithIDs(ctx, now)
		if err != nil {
			return 0, err
		}
		resetCount = res.Total()
	} else {
		count, err := sw.repo.ResetExpiredBudgets(ctx, now)
		if err != nil {
			return 0, err
		}
		resetCount = count
	}
	if outbox, ok := sw.repo.(storage.BudgetResetOutboxRepository); ok {
		pending, err := outbox.ListPendingBudgetResets(ctx, sw.cfg.BatchSize)
		if err != nil {
			return resetCount, err
		}
		if sw.limiter != nil {
			if err := sw.limiter.ResetSpendCounters(ctx, pending); err != nil {
				logger.Warn("Redis budget counter reset remains pending", slog.String("component", "finops"), slog.String("error", err.Error()))
				return resetCount, err
			}
		}
		ids := make([]string, 0, len(pending))
		notifier := sw.getSoftBudgetNotifier()
		for _, event := range pending {
			ids = append(ids, event.ID)
			if notifier != nil {
				notifier.ClearCooldown(ctx, event.OrgID, event.Scope, event.EntityID, string(domain.BudgetResetDaily))
				notifier.ClearCooldown(ctx, event.OrgID, event.Scope, event.EntityID, string(domain.BudgetResetMonthly))
			}
		}
		if err := outbox.MarkBudgetResetsDelivered(ctx, ids); err != nil {
			return resetCount, err
		}
	}
	if bwResetter, ok := sw.repo.(storage.BudgetWindowResetRepository); ok && bwResetter != nil {
		resetWindows, err := bwResetter.ResetExpiredBudgetWindowsWithResults(ctx, now)
		if err != nil {
			return resetCount, err
		}
		if len(resetWindows) > 0 {
			resetCount += len(resetWindows)
			if sw.limiter != nil {
				if err := sw.limiter.ResetBudgetWindowSpend(ctx, resetWindows); err != nil {
					logger.Warn("Redis budget window spend reset failed", slog.String("component", "finops"), slog.String("error", err.Error()))
				}
			}
		}
	} else if bwRepo, ok := sw.repo.(storage.BudgetWindowRepository); ok && bwRepo != nil {
		count, err := bwRepo.ResetExpiredBudgetWindows(ctx, now)
		if err != nil {
			return resetCount, err
		}
		resetCount += count
	}
	return resetCount, nil
}

func (sw *SpendWorker) refreshOutboxDepth(ctx context.Context) {
	if maint, ok := sw.repo.(storage.SpendOutboxMaintenanceRepository); ok {
		if depth, err := maint.CountPendingSpendEvents(ctx); err == nil {
			sw.pendingOutboxDepth.Store(depth)
		}
	}
}

func (sw *SpendWorker) markDeliveredBatch(ctx context.Context, ids []string) error {
	if len(ids) == 0 {
		return nil
	}
	if batchAck, ok := sw.repo.(storage.BatchSpendEventAckRepository); ok {
		return batchAck.MarkSpendEventsDelivered(ctx, ids)
	}
	var firstErr error
	for _, id := range ids {
		if err := sw.repo.MarkSpendEventDelivered(ctx, id); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (sw *SpendWorker) process(ctx context.Context) error {
	defer sw.refreshOutboxDepth(ctx)
	var firstErr error
	for {
		events, err := sw.repo.ClaimSpendEvents(ctx, sw.cfg.BatchSize, time.Minute)
		if err != nil {
			return err
		}
		if len(events) == 0 {
			return firstErr
		}
		if notifier := sw.getSoftBudgetNotifier(); notifier != nil {
			notifier.CheckAndNotifyForEvents(ctx, events)
		}
		dbStageStarted := time.Now()
		dbErr := sw.repo.RecordSpendBatch(ctx, events)
		sw.recordStage("outbox_db", dbStageStarted)
		if dbErr != nil {
			err := dbErr
			if firstErr == nil {
				firstErr = err
			}
			for _, ev := range events {
				attempt := ev.OutboxAttempt
				delay := time.Second << min(attempt, 8)
				if retryErr := sw.repo.RetrySpendEvent(ctx, ev.ID, err, time.Now().Add(delay), 12); retryErr != nil && firstErr == nil {
					firstErr = retryErr
				}
				if attempt >= 12 {
					sw.deadLetterCount.Add(1)
					logger.Error("FinOps spend event moved to dead-letter state", slog.String("component", "finops"), slog.String("event_id", ev.ID), slog.Int("attempts", attempt), slog.String("error", err.Error()))
				}
			}
			return firstErr
		}
		if notifier := sw.getSoftBudgetNotifier(); notifier != nil {
			notifier.CheckAndNotifyForEvents(ctx, events)
		}

		var redisErrs []error
		if sw.limiter != nil {
			batch := make([]ratelimit.SpendIncrementEvent, len(events))
			for i, ev := range events {
				batch[i] = ratelimit.SpendIncrementEvent{
					EventID:      ev.ID,
					RequestID:    ev.RequestID,
					VirtualKeyID: ev.VirtualKeyID,
					TeamID:       ev.TeamID,
					UserID:       ev.UserID,
					OrgID:        ev.OrgID,
					CostMicros:   ev.CostMicros,
				}
			}
			redisStageStarted := time.Now()
			redisErrs = sw.limiter.RecordSpendIncrementsBatch(ctx, batch)
			sw.recordStage("redis_settlement", redisStageStarted)
		}

		sw.hookMu.RLock()
		hook := sw.deploymentBudgetHook
		sw.hookMu.RUnlock()
		deliveredIDs := make([]string, 0, len(events))
		for i, ev := range events {
			if sw.limiter != nil && (ev.CostMicros != 0 || ev.RequestID != "") && i < len(redisErrs) && redisErrs[i] != nil {
				err := redisErrs[i]
				if firstErr == nil {
					firstErr = err
				}
				attempt := ev.OutboxAttempt
				delay := time.Second << min(attempt, 8)
				if retryErr := sw.repo.RetrySpendEvent(ctx, ev.ID, err, time.Now().Add(delay), 12); retryErr != nil && firstErr == nil {
					firstErr = retryErr
				}
				if attempt >= 12 {
					sw.deadLetterCount.Add(1)
					if sw.collector != nil {
						sw.collector.RecordSpendRedisDrift()
					}
					logger.Error("FinOps Redis spend reconciliation moved to dead-letter state", slog.String("component", "finops"), slog.String("event_id", ev.ID), slog.Int("attempts", attempt), slog.String("error", err.Error()))
				}
				continue
			}
			if hook != nil && (ev.DeploymentID != "" || ev.Provider != "") {
				cost := max(ev.CostMicros, int64(0))
				stageStarted := time.Now()
				hookCtx, cancel := context.WithTimeout(ctx, defaultRedisSettleTimeout)
				settleEvent := ev
				settleEvent.CostMicros = cost
				hookErr := hook.RecordSpendEvent(hookCtx, settleEvent)
				sw.recordStage("deployment_settlement", stageStarted)
				cancel()
				if hookErr != nil {
					if firstErr == nil {
						firstErr = hookErr
					}
					attempt := ev.OutboxAttempt
					delay := time.Second << min(attempt, 8)
					if retryErr := sw.repo.RetrySpendEvent(ctx, ev.ID, hookErr, time.Now().Add(delay), 12); retryErr != nil && firstErr == nil {
						firstErr = retryErr
					}
					if attempt >= 12 {
						sw.deadLetterCount.Add(1)
						logger.Error("FinOps deployment/provider settlement moved to dead-letter state", slog.String("component", "finops"), slog.String("event_id", ev.ID), slog.Int("attempts", attempt), slog.String("error", hookErr.Error()))
					}
					continue
				}
			}
			deliveredIDs = append(deliveredIDs, ev.ID)
		}

		if err := sw.markDeliveredBatch(ctx, deliveredIDs); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			logger.Error("Failed to acknowledge delivered FinOps events", slog.String("component", "finops"), slog.Int("count", len(deliveredIDs)), slog.String("error", err.Error()))
		}
	}
}
