package batches

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/logger"
)

const batchWorkerPollInterval = 500 * time.Millisecond

// JobOverride carries request-scoped state for a batch created by this replica.
// Durable workers on other replicas reconstruct the minimum identity and input
// file from storage instead.
type JobOverride struct {
	Identity      *domain.IdentityContext
	InputFile     *domain.CanonicalFile
	ReleaseBudget BudgetReleaseFunc
	QuotaHeaders  http.Header
	Local         bool
}

// WorkerPool runs a bounded number of leased batch workers on each replica.
type WorkerPool struct {
	svc *Service

	mu        sync.Mutex
	overrides map[string]JobOverride
	started   bool
	stopped   bool
	cancel    context.CancelFunc
	wg        sync.WaitGroup
	nudges    chan struct{}

	panics     atomic.Int64
	active     atomic.Int64
	peakActive atomic.Int64
}

// NewWorkerPool constructs a WorkerPool backed by svc.
func NewWorkerPool(svc *Service) *WorkerPool {
	return &WorkerPool{
		svc:       svc,
		overrides: make(map[string]JobOverride),
		nudges:    make(chan struct{}, 1),
	}
}

// RegisterOverride attaches request-scoped override state for batchID on this replica.
func (p *WorkerPool) RegisterOverride(batchID string, job JobOverride) {
	if p == nil {
		return
	}
	p.mu.Lock()
	p.overrides[batchID] = job
	p.mu.Unlock()
}

// TakeOverride retrieves and removes any locally registered override for batchID.
func (p *WorkerPool) TakeOverride(batchID string) (JobOverride, bool) {
	if p == nil {
		return JobOverride{}, false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	job, ok := p.overrides[batchID]
	if ok {
		delete(p.overrides, batchID)
	}
	return job, ok
}

// Start launches the configured worker count once. It is safe to call from both
// StartWorkers and a request handler (tests construct servers without calling
// StartWorkers).
func (p *WorkerPool) Start(parent context.Context) {
	if p == nil || p.svc == nil {
		return
	}
	p.mu.Lock()
	if p.started || p.stopped {
		p.mu.Unlock()
		return
	}
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithCancel(parent)
	p.cancel = cancel
	p.started = true
	workers := p.svc.config().WorkerCount
	if workers <= 0 {
		workers = 4
	}
	p.mu.Unlock()

	p.wg.Add(workers)
	for i := range workers {
		go p.workerLoop(ctx, i)
	}
}

// Nudge wakes a local worker without blocking. Claiming remains polling-based so
// a nudge lost to a replica crash is recovered by another replica.
func (p *WorkerPool) Nudge() {
	if p == nil {
		return
	}
	p.Start(context.Background())
	select {
	case p.nudges <- struct{}{}:
	default:
	}
}

// Stop cancels workers and waits for in-flight jobs up to the caller deadline.
func (p *WorkerPool) Stop(ctx context.Context) {
	if p == nil {
		return
	}
	p.mu.Lock()
	if p.stopped {
		p.mu.Unlock()
		return
	}
	p.stopped = true
	cancel := p.cancel
	p.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	done := make(chan struct{})
	go func() {
		p.wg.Wait()
		close(done)
	}()
	if ctx == nil {
		<-done
		return
	}
	select {
	case <-done:
	case <-ctx.Done():
	}
}

// PanicCount reports recovered batch worker panics (batch_worker_panics_total).
func (p *WorkerPool) PanicCount() int64 {
	if p == nil {
		return 0
	}
	return p.panics.Load()
}

// RecordPanic increments the recovered batch panic counter.
func (p *WorkerPool) RecordPanic() {
	if p == nil {
		return
	}
	p.panics.Add(1)
}

// PeakActive reports the high-water mark of concurrently executing jobs.
func (p *WorkerPool) PeakActive() int64 {
	if p == nil {
		return 0
	}
	return p.peakActive.Load()
}

// ActiveCount reports the number of currently executing batch jobs.
func (p *WorkerPool) ActiveCount() int64 {
	if p == nil {
		return 0
	}
	return p.active.Load()
}

func (p *WorkerPool) workerLoop(ctx context.Context, index int) {
	defer p.wg.Done()
	ticker := time.NewTicker(batchWorkerPollInterval)
	defer ticker.Stop()
	workerID := batchWorkerID(index)
	for {
		select {
		case <-ctx.Done():
			return
		case <-p.nudges:
		case <-ticker.C:
		}
		p.drain(ctx, workerID)
	}
}

func (p *WorkerPool) drain(ctx context.Context, workerID string) {
	cfg := p.svc.config()
	for {
		if ctx.Err() != nil {
			return
		}
		batch, err := p.svc.store.ClaimNextBatchJob(ctx, workerID, cfg.LeaseDuration, cfg.MaxConcurrentPerOrg)
		if err != nil {
			logger.WarnContext(ctx, "Failed to claim batch job", "error", err.Error())
			return
		}
		if batch == nil {
			return
		}
		p.RunJob(ctx, batch)
	}
}

// RunJob executes a single claimed batch job with panic isolation and active
// concurrency tracking.
func (p *WorkerPool) RunJob(ctx context.Context, batch *domain.CanonicalBatch) {
	cur := p.active.Add(1)
	for {
		peak := p.peakActive.Load()
		if cur <= peak || p.peakActive.CompareAndSwap(peak, cur) {
			break
		}
	}
	job, hasOverride := p.TakeOverride(batch.ID)
	defer p.active.Add(-1)

	defer func() {
		if r := recover(); r != nil {
			p.panics.Add(1)
			logger.Error("Batch worker panic recovered", "batch_id", batch.ID, "panic", r)
			now := time.Now().UTC()
			lastErr := "internal batch worker error"
			if err := p.svc.store.FinalizeBatchJob(context.Background(), batch.ID, batch.LeaseOwner, "failed", "", "", batch.RequestCounts, lastErr, &now); err != nil {
				logger.Warn("Failed to mark panicked batch failed", "batch_id", batch.ID, "error", err.Error())
			}
		}
	}()

	if !hasOverride {
		job = JobOverride{}
	}
	p.svc.ProcessBatchJob(ctx, batch, job, false)
}

func batchWorkerID(index int) string {
	host, _ := os.Hostname()
	if host == "" {
		host = "gateway"
	}
	return fmt.Sprintf("%s-batch-%d", host, index)
}
