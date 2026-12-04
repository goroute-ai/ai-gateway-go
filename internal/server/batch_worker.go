package server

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

// batchJobOverride carries request-scoped state for a batch created by this
// replica. Durable workers on other replicas reconstruct the minimum identity
// and input file from PostgreSQL instead.
type batchJobOverride struct {
	idCtx         *domain.IdentityContext
	inputFile     *domain.CanonicalFile
	releaseBudget func(actualTokens int, overrideCostMicros int64)
	quotaHeaders  http.Header
	local         bool
}

// BatchWorkerPool runs a bounded number of leased batch workers on each replica.
type BatchWorkerPool struct {
	s *GatewayServer

	mu        sync.Mutex
	overrides map[string]batchJobOverride
	started   bool
	stopped   bool
	cancel    context.CancelFunc
	wg        sync.WaitGroup
	nudges    chan struct{}

	panics     atomic.Int64
	active     atomic.Int64
	peakActive atomic.Int64
}

func newBatchWorkerPool(s *GatewayServer) *BatchWorkerPool {
	return &BatchWorkerPool{
		s:         s,
		overrides: make(map[string]batchJobOverride),
		nudges:    make(chan struct{}, 1),
	}
}

func (p *BatchWorkerPool) registerOverride(batchID string, job batchJobOverride) {
	if p == nil {
		return
	}
	p.mu.Lock()
	p.overrides[batchID] = job
	p.mu.Unlock()
}

func (p *BatchWorkerPool) takeOverride(batchID string) (batchJobOverride, bool) {
	if p == nil {
		return batchJobOverride{}, false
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
func (p *BatchWorkerPool) Start(parent context.Context) {
	if p == nil || p.s == nil {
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
	workers := p.s.cfg.Batch.WorkerCount
	if workers <= 0 {
		workers = 4
	}
	p.mu.Unlock()

	p.wg.Add(workers)
	for i := 0; i < workers; i++ {
		go p.workerLoop(ctx, i)
	}
}

// Nudge wakes a local worker without blocking. Claiming remains polling-based so
// a nudge lost to a replica crash is recovered by another replica.
func (p *BatchWorkerPool) Nudge() {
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
func (p *BatchWorkerPool) Stop(ctx context.Context) {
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
func (p *BatchWorkerPool) PanicCount() int64 {
	if p == nil {
		return 0
	}
	return p.panics.Load()
}

// PeakActive reports the high-water mark of concurrently executing jobs.
func (p *BatchWorkerPool) PeakActive() int64 {
	if p == nil {
		return 0
	}
	return p.peakActive.Load()
}

func (p *BatchWorkerPool) workerLoop(ctx context.Context, index int) {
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

func (p *BatchWorkerPool) drain(ctx context.Context, workerID string) {
	cfg := p.s.cfg.Batch
	for {
		if ctx.Err() != nil {
			return
		}
		batch, err := p.s.repo.ClaimNextBatchJob(ctx, workerID, cfg.LeaseDuration, cfg.MaxConcurrentPerOrg)
		if err != nil {
			logger.WarnContext(ctx, "Failed to claim batch job", "error", err.Error())
			return
		}
		if batch == nil {
			return
		}
		p.runJob(ctx, batch)
	}
}

func (p *BatchWorkerPool) runJob(ctx context.Context, batch *domain.CanonicalBatch) {
	p.active.Add(1)
	for {
		peak := p.peakActive.Load()
		if p.active.Load() <= peak || p.peakActive.CompareAndSwap(peak, p.active.Load()) {
			break
		}
	}
	job, hasOverride := p.takeOverride(batch.ID)
	defer p.active.Add(-1)

	defer func() {
		if r := recover(); r != nil {
			p.panics.Add(1)
			logger.Error("Batch worker panic recovered", "batch_id", batch.ID, "panic", r)
			now := time.Now().UTC()
			lastErr := "internal batch worker error"
			if err := p.s.repo.FinalizeBatchJob(context.Background(), batch.ID, batch.LeaseOwner, "failed", "", "", batch.RequestCounts, lastErr, &now); err != nil {
				logger.Warn("Failed to mark panicked batch failed", "batch_id", batch.ID, "error", err.Error())
			}
		}
	}()

	if !hasOverride {
		job = batchJobOverride{}
	}
	p.s.processBatchJob(ctx, batch, job, false)
}

func batchWorkerID(index int) string {
	host, _ := os.Hostname()
	if host == "" {
		host = "gateway"
	}
	return fmt.Sprintf("%s-batch-%d", host, index)
}
