package health

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

type blockingStatusRepo struct {
	*storage.MemoryRepository
	started    chan struct{}
	release    chan struct{}
	startOnce  sync.Once
	respectCtx bool
}

func newBlockingStatusRepo(respectCtx bool) *blockingStatusRepo {
	return &blockingStatusRepo{
		MemoryRepository: storage.NewMemoryRepository(),
		started:          make(chan struct{}),
		release:          make(chan struct{}),
		respectCtx:       respectCtx,
	}
}

func (r *blockingStatusRepo) UpdateDeploymentStatus(ctx context.Context, depID string, status domain.DeploymentStatus) error {
	r.startOnce.Do(func() { close(r.started) })
	if r.respectCtx {
		select {
		case <-r.release:
		case <-ctx.Done():
			return ctx.Err()
		}
	} else {
		<-r.release
	}
	return r.MemoryRepository.UpdateDeploymentStatus(ctx, depID, status)
}

func cooldownDeployment(t *testing.T, repo *storage.MemoryRepository, id string) *domain.Deployment {
	t.Helper()
	dep := &domain.Deployment{
		ID:             id,
		DeploymentName: id,
		Status:         domain.DeploymentStatusCooldown,
		GlobalModel: &domain.GlobalModel{
			Provider:  domain.ProviderOpenAI,
			ModelName: "gpt-4.1-mini",
		},
	}
	if err := repo.CreateDeployment(context.Background(), dep); err != nil {
		t.Fatalf("CreateDeployment: %v", err)
	}
	return dep
}

func TestHealthDBWriteDoesNotHoldReadLock(t *testing.T) {
	repo := newBlockingStatusRepo(false)
	dep := cooldownDeployment(t, repo.MemoryRepository, "dep-lock-free")
	mon := NewMonitor(repo, nil, nil, 10*time.Second, time.Second)
	mon.reports[dep.ID] = &DeploymentHealthReport{
		DeploymentID:  dep.ID,
		Status:        StateUnhealthy,
		LastCheckedAt: time.Now().UTC().Add(-time.Second),
	}

	done := make(chan struct{})
	go func() {
		mon.recordOutcome(dep, 12, nil)
		close(done)
	}()

	select {
	case <-repo.started:
	case <-time.After(2 * time.Second):
		t.Fatal("DB status update never started")
	}

	start := time.Now()
	for i := 0; i < 1000; i++ {
		if !mon.IsHealthyWithMaxAge(dep.ID, time.Minute) {
			t.Fatalf("expected healthy report after successful probe, call %d", i)
		}
	}
	elapsed := time.Since(start)
	if elapsed > 50*time.Millisecond {
		t.Fatalf("1000 health reads took %v while DB write blocked; read lock is still held across I/O", elapsed)
	}

	close(repo.release)
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("recordOutcome did not finish")
	}
	mon.Stop()
}

func TestHealthStopCancelsAndJoinsActiveWrite(t *testing.T) {
	repo := newBlockingStatusRepo(true)
	dep := cooldownDeployment(t, repo.MemoryRepository, "dep-stop-join")
	mon := NewMonitor(repo, nil, nil, 10*time.Second, 50*time.Millisecond)
	mon.dbWriteTimeout = 100 * time.Millisecond

	mon.probeWG.Add(1)
	go func() {
		defer mon.probeWG.Done()
		mon.recordOutcome(dep, 5, nil)
	}()

	select {
	case <-repo.started:
	case <-time.After(2 * time.Second):
		t.Fatal("DB status update never started")
	}

	stopped := make(chan struct{})
	start := time.Now()
	go func() {
		mon.Stop()
		close(stopped)
	}()
	select {
	case <-stopped:
	case <-time.After(2 * time.Second):
		t.Fatal("Stop did not return after canceling the in-flight write")
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("Stop took %v; cancellation should unblock the bounded DB write", elapsed)
	}
}
