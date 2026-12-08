package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/finops"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

type shutdownJoinTrackingRepo struct {
	*storage.MemoryRepository
	pruneStarted   chan struct{}
	pruneOnce      sync.Once
	pruneFinished  atomic.Bool
	streamStarted  chan struct{}
	streamOnce     sync.Once
	streamFinished atomic.Bool
}

func (r *shutdownJoinTrackingRepo) PruneSpendLogsBefore(ctx context.Context, before time.Time, limit int) (int64, error) {
	r.pruneOnce.Do(func() { close(r.pruneStarted) })
	<-ctx.Done()
	r.pruneFinished.Store(true)
	return r.MemoryRepository.PruneSpendLogsBefore(ctx, before, limit)
}

func (r *shutdownJoinTrackingRepo) ClaimStaleStreamAccountingSessions(ctx context.Context, olderThan time.Time, limit int) ([]*domain.StreamAccountingSession, error) {
	r.streamOnce.Do(func() { close(r.streamStarted) })
	<-ctx.Done()
	r.streamFinished.Store(true)
	return r.MemoryRepository.ClaimStaleStreamAccountingSessions(ctx, olderThan, limit)
}

func TestGatewayServer_ShutdownJoinsWorkersAndSoftBudgetNotifier(t *testing.T) {
	webhookStarted := make(chan struct{})
	releaseWebhook := make(chan struct{})
	var webhookCompleted atomic.Bool
	var webhookOnce sync.Once
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(releaseWebhook) }) }
	t.Cleanup(release)

	webhookSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		webhookOnce.Do(func() { close(webhookStarted) })
		<-releaseWebhook
		webhookCompleted.Store(true)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(webhookSrv.Close)

	mr := miniredis.RunT(t)
	rf := storage.NewRedisFabric(mr.Addr(), "", 0)
	t.Cleanup(func() { _ = rf.Close() })

	repo := &shutdownJoinTrackingRepo{
		MemoryRepository: storage.NewMemoryRepository(),
		pruneStarted:     make(chan struct{}),
		streamStarted:    make(chan struct{}),
	}

	cfg := defaultTestConfig()
	cfg.FinOps.SpendLogRetentionDays = 30
	cfg.FinOps.SoftBudgetWebhookURL = webhookSrv.URL
	cfg.FinOps.SoftBudgetCooldownSec = 60
	cfg.Security.Network.OutboundSSRF.AllowPrivateNetworks = true
	cfg.Security.Network.OutboundSSRF.AllowInsecureHTTP = true

	gw, err := New(cfg, repo, rf, nil)
	if err != nil {
		t.Fatalf("New GatewayServer: %v", err)
	}
	t.Cleanup(func() {
		release()
		_ = gw.Shutdown(context.Background())
	})

	// Start all background workers on an uncanceled context so Shutdown must
	// explicitly cancel and join them.
	gw.StartWorkers(context.Background())

	select {
	case <-repo.pruneStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for ledger retention pruner to start")
	}
	select {
	case <-repo.streamStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for stream accounting recovery loop to start")
	}

	// Trigger an in-flight soft budget webhook notification.
	if !gw.softBudgetNotifier.NotifyIfExceeded(t.Context(), finops.SoftBudgetAlert{
		OrgID:            "org-shutdown-join",
		Scope:            "virtual_key",
		EntityID:         "vk-shutdown-join",
		SoftBudgetMicros: 500,
		MaxBudgetMicros:  1000,
		SpentMicros:      600,
	}) {
		t.Fatal("expected soft budget notification to be dispatched")
	}

	select {
	case <-webhookStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for soft budget webhook request to arrive")
	}

	shutdownDone := make(chan error, 1)
	go func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		shutdownDone <- gw.Shutdown(shutdownCtx)
	}()

	// Shutdown must wait until the in-flight soft budget webhook finishes.
	select {
	case err := <-shutdownDone:
		t.Fatalf("Shutdown returned before in-flight soft budget webhook finished: err=%v completed=%v", err, webhookCompleted.Load())
	case <-time.After(50 * time.Millisecond):
	}

	release()

	select {
	case err := <-shutdownDone:
		if err != nil {
			t.Fatalf("Shutdown returned error: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for Shutdown to complete")
	}

	if !repo.pruneFinished.Load() {
		t.Fatal("expected ledger retention pruner to exit before Shutdown returned")
	}
	if !repo.streamFinished.Load() {
		t.Fatal("expected stream accounting recovery loop to exit before Shutdown returned")
	}
	if !webhookCompleted.Load() {
		t.Fatal("expected soft budget webhook delivery to complete before Shutdown returned")
	}

	// Repeated Shutdown and StartWorkers-after-Shutdown must be safe no-ops.
	if err := gw.Shutdown(context.Background()); err != nil {
		t.Fatalf("second Shutdown returned error: %v", err)
	}
	gw.StartWorkers(context.Background())
}
