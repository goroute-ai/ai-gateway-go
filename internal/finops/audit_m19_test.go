package finops_test

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/finops"
	"github.com/goroute-ai/ai-gateway-go/internal/router"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

func TestM19ConcurrentAndRestartOutboxCapacity(t *testing.T) {
	repo := storage.NewMemoryRepository()
	cfg := config.FinOpsConfig{ChannelBufferSize: 10}
	workers := []*finops.SpendWorker{finops.NewSpendWorker(repo, nil, cfg), finops.NewSpendWorker(repo, nil, cfg)}
	start := make(chan struct{})
	var wg sync.WaitGroup
	var successes, rejected atomic.Int64
	for i := range 100 {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			err := workers[i%2].Record(t.Context(), domain.SpendEvent{ID: fmt.Sprintf("event-%03d", i), OrgID: "org", CostMicros: 1})
			if err == nil {
				successes.Add(1)
			} else if errors.Is(err, finops.ErrOutboxBackpressure) {
				rejected.Add(1)
			} else {
				t.Errorf("unexpected Record error: %v", err)
			}
		}(i)
	}
	close(start)
	wg.Wait()
	if got := successes.Load(); got != 10 {
		t.Fatalf("successful inserts = %d, want exactly 10", got)
	}
	if got := rejected.Load(); got != 90 {
		t.Fatalf("backpressure rejections = %d, want 90", got)
	}
	if pending, err := repo.CountPendingSpendEvents(t.Context()); err != nil || pending != 10 {
		t.Fatalf("durable pending = %d, err=%v; want 10", pending, err)
	}

	// A new process must observe the existing durable backlog immediately.
	restarted := finops.NewSpendWorker(repo, nil, cfg)
	if err := restarted.Record(t.Context(), domain.SpendEvent{ID: "after-restart"}); !errors.Is(err, finops.ErrOutboxBackpressure) {
		t.Fatalf("restart admission error = %v, want backpressure", err)
	}
}

type concurrencyProbeRepository struct {
	*storage.MemoryRepository
	active  atomic.Int32
	maximum atomic.Int32
	entered chan struct{}
	release chan struct{}
}

func (r *concurrencyProbeRepository) ClaimSpendEvents(ctx context.Context, limit int, lease time.Duration) ([]domain.SpendEvent, error) {
	active := r.active.Add(1)
	defer r.active.Add(-1)
	for {
		previous := r.maximum.Load()
		if active <= previous || r.maximum.CompareAndSwap(previous, active) {
			break
		}
	}
	select {
	case r.entered <- struct{}{}:
	default:
	}
	select {
	case <-r.release:
		return nil, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func TestM19WorkerCountControlsConcurrentClaims(t *testing.T) {
	repo := &concurrencyProbeRepository{MemoryRepository: storage.NewMemoryRepository(), entered: make(chan struct{}, 8), release: make(chan struct{})}
	worker := finops.NewSpendWorker(repo, nil, config.FinOpsConfig{WorkerCount: 4, FlushInterval: time.Millisecond})
	worker.Start(t.Context())
	for range 4 {
		select {
		case <-repo.entered:
		case <-time.After(5 * time.Second):
			close(repo.release)
			t.Fatalf("only %d of 4 configured workers entered ClaimSpendEvents", repo.maximum.Load())
		}
	}
	close(repo.release)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if err := worker.Stop(ctx); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if got := repo.maximum.Load(); got < 4 {
		t.Fatalf("maximum concurrent claims = %d, want 4", got)
	}
}

type failOnceDeploymentRecorder struct {
	calls atomic.Int32
}

func (r *failOnceDeploymentRecorder) RecordSpendEvent(context.Context, string, string, string, string, string, int64) error {
	if r.calls.Add(1) == 1 {
		return errors.New("synthetic deployment settlement failure")
	}
	return nil
}

func TestM19DeploymentSettlementFailureRetriesDurableEvent(t *testing.T) {
	repo := storage.NewMemoryRepository()
	worker := finops.NewSpendWorker(repo, nil, config.FinOpsConfig{})
	recorder := &failOnceDeploymentRecorder{}
	worker.SetDeploymentSpendRecorder(recorder)
	event := domain.SpendEvent{ID: "retry-deployment", OrgID: "org", DeploymentID: "dep", CostMicros: 100, StatusCode: 200}
	if err := worker.Record(t.Context(), event); err != nil {
		t.Fatalf("Record: %v", err)
	}
	if err := worker.FlushNow(t.Context()); err == nil {
		t.Fatal("first flush must expose settlement failure")
	}
	if pending, err := repo.CountPendingSpendEvents(t.Context()); err != nil || pending != 1 {
		t.Fatalf("pending after failure = %d, err=%v; want 1", pending, err)
	}
	if err := repo.RetrySpendEvent(t.Context(), event.ID, errors.New("test retry"), time.Now().Add(-time.Second), 12); err != nil {
		t.Fatalf("RetrySpendEvent: %v", err)
	}
	if err := worker.FlushNow(t.Context()); err != nil {
		t.Fatalf("retry flush: %v", err)
	}
	if got := recorder.calls.Load(); got != 2 {
		t.Fatalf("hook calls = %d, want 2", got)
	}
	if pending, err := repo.CountPendingSpendEvents(t.Context()); err != nil || pending != 0 {
		t.Fatalf("pending after retry = %d, err=%v; want 0", pending, err)
	}
}

func TestM19DeploymentSpendReceiptRecoversAfterRedisFailure(t *testing.T) {
	mr := miniredis.RunT(t)
	fabric := storage.NewRedisFabric(mr.Addr(), "", 0)
	t.Cleanup(func() { _ = fabric.Close() })
	tracker := router.NewDeploymentBudgetTracker(fabric)
	mr.Close()
	if err := tracker.RecordSpendEvent(t.Context(), "recover-event", "org", "dep", "openai", "never", 100); err == nil {
		t.Fatal("expected Redis failure")
	}
	if err := mr.Restart(); err != nil {
		t.Fatalf("restart Redis: %v", err)
	}
	for range 2 {
		if err := tracker.RecordSpendEvent(t.Context(), "recover-event", "org", "dep", "openai", "never", 100); err != nil {
			t.Fatalf("recovery RecordSpendEvent: %v", err)
		}
	}
	if got, err := mr.Get(router.DeploymentBudgetKey("org", "dep", "never")); err != nil || got != "100" {
		t.Fatalf("deployment spend = %q, err=%v; want 100", got, err)
	}
}

func TestM19DeploymentSpendReceiptDeduplicatesReplay(t *testing.T) {
	mr := miniredis.RunT(t)
	fabric := storage.NewRedisFabric(mr.Addr(), "", 0)
	t.Cleanup(func() { _ = fabric.Close() })
	tracker := router.NewDeploymentBudgetTracker(fabric)
	for range 2 {
		if err := tracker.RecordSpendEvent(t.Context(), "same-event", "org", "dep", "openai", "never", 100); err != nil {
			t.Fatalf("RecordSpendEvent: %v", err)
		}
	}
	if got, err := mr.Get(router.DeploymentBudgetKey("org", "dep", "never")); err != nil || got != "100" {
		t.Fatalf("deployment spend = %q, err=%v; want 100", got, err)
	}
	if got, err := mr.Get(router.ProviderBudgetKey("org", "openai", "never")); err != nil || got != "100" {
		t.Fatalf("provider spend = %q, err=%v; want 100", got, err)
	}
}
