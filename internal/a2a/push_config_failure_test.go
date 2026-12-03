package a2a_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/a2a"
	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/security/network"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

type failingPushConfigRepository struct {
	storage.Repository
}

func (failingPushConfigRepository) GetA2APushNotificationConfig(context.Context, string) (*domain.A2APushNotificationConfig, error) {
	return nil, errors.New("synthetic push config lookup failure")
}

func TestA2AOutbox_PushConfigLookupFailureFailsClosed(t *testing.T) {
	ctx := context.Background()
	mem := storage.NewMemoryRepository()
	if err := mem.CreateA2AOutboxEvent(ctx, &domain.A2AOutboxEvent{
		ID:            "ev_push_lookup_failure",
		TaskID:        "task_push_lookup_failure",
		EventType:     "status",
		TargetURL:     "http://127.0.0.1:1/unreachable",
		PayloadJSON:   `{}`,
		Status:        domain.OutboxStatusPending,
		NextAttemptAt: time.Now().UTC().Add(-time.Second),
	}); err != nil {
		t.Fatalf("CreateA2AOutboxEvent: %v", err)
	}

	var calls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()
	ev, err := mem.GetA2AOutboxEvent(ctx, "ev_push_lookup_failure")
	if err != nil {
		t.Fatalf("GetA2AOutboxEvent: %v", err)
	}
	ev.TargetURL = upstream.URL
	if err := mem.UpdateA2AOutboxEvent(ctx, ev); err != nil {
		t.Fatalf("UpdateA2AOutboxEvent: %v", err)
	}

	policy, err := network.NewPolicy(config.OutboundSSRFConfig{AllowPrivateNetworks: true, AllowInsecureHTTP: true})
	if err != nil {
		t.Fatalf("NewPolicy: %v", err)
	}
	worker := a2a.NewOutboxWorker(failingPushConfigRepository{Repository: mem}, policy, 3, time.Second)
	worker.ProcessPendingEvents(ctx)
	if got := calls.Load(); got != 0 {
		t.Fatalf("push config lookup failure emitted %d unauthenticated requests, want 0", got)
	}
	stored, err := mem.GetA2AOutboxEvent(ctx, "ev_push_lookup_failure")
	if err != nil {
		t.Fatalf("GetA2AOutboxEvent after failure: %v", err)
	}
	if stored.Status == domain.OutboxStatusSent {
		t.Fatal("event with unreadable push credentials was marked sent")
	}
}
