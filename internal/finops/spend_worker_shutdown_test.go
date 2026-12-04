package finops_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/finops"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

type blockingOutboxRepository struct {
	storage.Repository
	started sync.Once
	claimed chan struct{}
	release chan struct{}
}

func (r *blockingOutboxRepository) EnqueueSpendEvent(context.Context, domain.SpendEvent) error {
	return nil
}

func (r *blockingOutboxRepository) ClaimSpendEvents(ctx context.Context, _ int, _ time.Duration) ([]domain.SpendEvent, error) {
	r.started.Do(func() { close(r.claimed) })
	select {
	case <-r.release:
		return nil, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (r *blockingOutboxRepository) RecordSpendBatch(context.Context, []domain.SpendEvent) error {
	return nil
}

func (r *blockingOutboxRepository) MarkSpendEventDelivered(context.Context, string) error {
	return nil
}

func (r *blockingOutboxRepository) RetrySpendEvent(context.Context, string, error, time.Time, int) error {
	return nil
}

func TestSpendWorkerStopTimesOutAndRejectsRecord(t *testing.T) {
	repo := &blockingOutboxRepository{
		claimed: make(chan struct{}),
		release: make(chan struct{}),
	}
	worker := finops.NewSpendWorker(repo, nil, config.FinOpsConfig{
		BatchSize:     10,
		FlushInterval: time.Hour,
	})

	rootCtx, rootCancel := context.WithCancel(context.Background())
	defer rootCancel()
	worker.Start(rootCtx)

	flushDone := make(chan struct{})
	go func() {
		defer close(flushDone)
		_ = worker.FlushNow(context.Background())
	}()

	select {
	case <-repo.claimed:
	case <-time.After(2 * time.Second):
		t.Fatal("worker did not begin claiming spend events")
	}

	stopCtx, stopCancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer stopCancel()
	if err := worker.Stop(stopCtx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected DeadlineExceeded from Stop, got %v", err)
	}

	if err := worker.Record(context.Background(), domain.SpendEvent{RequestID: "after-stop"}); !errors.Is(err, finops.ErrSpendWorkerStopping) {
		t.Fatalf("expected ErrSpendWorkerStopping, got %v", err)
	}

	close(repo.release)
	select {
	case <-flushDone:
	case <-time.After(2 * time.Second):
		t.Fatal("blocked flush did not return after release")
	}

	drainCtx, drainCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer drainCancel()
	if err := worker.Stop(drainCtx); err != nil {
		t.Fatalf("worker did not drain after release: %v", err)
	}
}
