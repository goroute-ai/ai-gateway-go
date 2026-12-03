package finops

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

type auditM17BlockingRepository struct {
	*storage.MemoryRepository
	claimStarted chan struct{}
}

func (r *auditM17BlockingRepository) ClaimSpendEvents(ctx context.Context, limit int, lease time.Duration) ([]domain.SpendEvent, error) {
	select {
	case r.claimStarted <- struct{}{}:
	default:
	}
	<-ctx.Done()
	return nil, ctx.Err()
}

func TestAuditM17BlockedFinalFlush(t *testing.T) {
	repo := &auditM17BlockingRepository{MemoryRepository: storage.NewMemoryRepository(), claimStarted: make(chan struct{}, 1)}
	worker := NewSpendWorker(repo, nil, config.FinOpsConfig{BatchSize: 1, FlushInterval: time.Hour})
	worker.Start(context.Background())
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	err := worker.Stop(ctx)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected bounded stop error, got %v", err)
	}
	select {
	case <-worker.doneCh:
	case <-time.After(time.Second):
		t.Fatal("worker survived the timed-out stop")
	}
	if err := worker.Record(context.Background(), domain.SpendEvent{}); !errors.Is(err, ErrSpendWorkerStopped) {
		t.Fatalf("worker accepted a record while stopped: %v", err)
	}
}
