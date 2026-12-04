package a2a

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/security/network"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

type failingAckRepository struct {
	*storage.MemoryRepository
}

func (r *failingAckRepository) MarkA2AStreamPublicationSuccess(context.Context, string) error {
	return errors.New("synthetic publication acknowledgement failure")
}

type failingOutboxUpdateRepository struct {
	*storage.MemoryRepository
}

func (r *failingOutboxUpdateRepository) UpdateA2AOutboxEvent(context.Context, *domain.A2AOutboxEvent) error {
	return errors.New("synthetic outbox transition failure")
}

func TestAuditM20PublisherEnvelopeAndAcknowledgementErrors(t *testing.T) {
	ctx := context.Background()
	mr := miniredis.RunT(t)
	fabric := storage.NewRedisFabric(mr.Addr(), "", 0)
	t.Cleanup(func() { _ = fabric.Close() })
	repo := &failingAckRepository{MemoryRepository: storage.NewMemoryRepository()}
	task := &domain.A2ATask{ID: "task", AgentID: "agent", OrgID: "org", VirtualKeyID: "key", State: domain.A2ATaskStateWorking, CreatedAt: time.Now(), UpdatedAt: time.Now()}
	if err := repo.CreateA2ATask(ctx, task); err != nil {
		t.Fatal(err)
	}
	event, err := repo.AppendA2ATaskEvent(ctx, task.ID, "status", `{"state":"working","message":"synthetic"}`)
	if err != nil {
		t.Fatal(err)
	}
	sub := fabric.Client().Subscribe(ctx, "gw:a2a:events:task")
	t.Cleanup(func() { _ = sub.Close() })
	if _, err := sub.Receive(ctx); err != nil {
		t.Fatal(err)
	}
	if err := NewStreamPublisher(repo, fabric, time.Millisecond).PublishPending(ctx); err == nil {
		t.Fatal("expected acknowledgement failure")
	}
	message, err := sub.ReceiveMessage(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var envelope domain.A2AStreamEnvelope
	if err := json.Unmarshal([]byte(message.Payload), &envelope); err != nil {
		t.Fatal(err)
	}
	if envelope.Version != 1 || envelope.EventID != event.ID || envelope.EventSeq != 1 || envelope.TaskID != task.ID || envelope.EventType != "status" || envelope.State != "working" || string(envelope.Payload) != event.PayloadJSON {
		t.Fatalf("unexpected envelope: %+v", envelope)
	}
}

func TestAuditM20OutboxAttemptAndTransitionErrors(t *testing.T) {
	policy, err := network.NewPolicy(config.OutboundSSRFConfig{AllowPrivateNetworks: true, AllowInsecureHTTP: true})
	if err != nil {
		t.Fatal(err)
	}
	var attemptHeader string
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attemptHeader = r.Header.Get("X-Gateway-Delivery-Attempt")
		w.WriteHeader(http.StatusNoContent)
	}))
	defer target.Close()
	repo := &failingOutboxUpdateRepository{MemoryRepository: storage.NewMemoryRepository()}
	event := &domain.A2AOutboxEvent{ID: "event", TaskID: "task", TargetURL: target.URL, PayloadJSON: `{}`, Status: domain.OutboxStatusPending, NextAttemptAt: time.Now().Add(-time.Second)}
	if err := repo.CreateA2AOutboxEvent(context.Background(), event); err != nil {
		t.Fatal(err)
	}
	worker := NewOutboxWorker(repo, policy, 3, time.Millisecond)
	if err := worker.ProcessPendingEvents(context.Background()); err == nil || !strings.Contains(err.Error(), "synthetic outbox transition failure") {
		t.Fatalf("transition error = %v", err)
	}
	if attemptHeader != "1" {
		t.Fatalf("first delivery attempt header = %q, want 1", attemptHeader)
	}
}

type pausedBackfillRepository struct {
	*storage.MemoryRepository
	once    sync.Once
	entered chan struct{}
	release chan struct{}
}

func (r *pausedBackfillRepository) ListA2ATaskEvents(ctx context.Context, taskID string, afterSeq int64, limit int) ([]*domain.A2ATaskEvent, error) {
	var err error
	r.once.Do(func() {
		close(r.entered)
		select {
		case <-r.release:
		case <-ctx.Done():
			err = ctx.Err()
		}
	})
	if err != nil {
		return nil, err
	}
	return r.MemoryRepository.ListA2ATaskEvents(ctx, taskID, afterSeq, limit)
}

func TestAuditM20PausedBackfillDeduplicatesAndResumes(t *testing.T) {
	mr := miniredis.RunT(t)
	fabric := storage.NewRedisFabric(mr.Addr(), "", 0)
	t.Cleanup(func() { _ = fabric.Close() })
	repo := &pausedBackfillRepository{MemoryRepository: storage.NewMemoryRepository(), entered: make(chan struct{}), release: make(chan struct{})}
	ctx := context.Background()
	task := &domain.A2ATask{ID: "task", AgentID: "agent", OrgID: "org", VirtualKeyID: "key", State: domain.A2ATaskStateWorking, CreatedAt: time.Now(), UpdatedAt: time.Now()}
	if err := repo.CreateA2ATask(ctx, task); err != nil {
		t.Fatal(err)
	}
	if _, err := repo.AppendA2ATaskEvent(ctx, task.ID, "status", `{"state":"submitted"}`); err != nil {
		t.Fatal(err)
	}
	identity := &domain.IdentityContext{OrgID: "org", VirtualKeyID: "key"}
	recorder := httptest.NewRecorder()
	requestCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	request := httptest.NewRequest(http.MethodGet, "/tasks/task:subscribe", nil).WithContext(requestCtx)
	done := make(chan struct{})
	go func() {
		NewStreamSubscriber(repo, fabric).SubscribeTaskStreamForAgent(recorder, request, identity, "agent", "agent", task.ID, domain.TaskVisibilityKeyStrict)
		close(done)
	}()
	select {
	case <-repo.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("subscriber did not reach paused backfill")
	}
	if _, err := repo.AppendA2ATaskEvent(ctx, task.ID, "status", `{"state":"working"}`); err != nil {
		t.Fatal(err)
	}
	publisher := NewStreamPublisher(repo, fabric, time.Millisecond)
	if err := publisher.PublishPending(ctx); err != nil {
		t.Fatal(err)
	}
	close(repo.release)
	time.Sleep(30 * time.Millisecond)
	if _, err := repo.AppendA2ATaskEvent(ctx, task.ID, "status", `{"state":"completed"}`); err != nil {
		t.Fatal(err)
	}
	if err := publisher.PublishPending(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("terminal live event did not close the stream")
	}
	body := recorder.Body.String()
	for _, id := range []string{"id: 1\n", "id: 2\n", "id: 3\n"} {
		if count := strings.Count(body, id); count != 1 {
			t.Fatalf("%q occurred %d times in body:\n%s", id, count, body)
		}
	}
	if strings.Contains(body, `"event_id"`) || !strings.Contains(body, `"state":"completed"`) {
		t.Fatalf("SSE must contain raw event payloads, not Redis envelopes:\n%s", body)
	}
	if err := repo.UpdateA2ATaskState(ctx, task.ID, domain.A2ATaskStateCompleted, `{}`, 0); err != nil {
		t.Fatal(err)
	}
	resumeRecorder := httptest.NewRecorder()
	resumeRequest := httptest.NewRequest(http.MethodGet, "/tasks/task:subscribe", nil)
	resumeRequest.Header.Set("Last-Event-ID", "2")
	NewStreamSubscriber(repo, fabric).SubscribeTaskStreamForAgent(resumeRecorder, resumeRequest, identity, "agent", "agent", task.ID, domain.TaskVisibilityKeyStrict)
	resumeBody := resumeRecorder.Body.String()
	if strings.Contains(resumeBody, "id: 2\n") || strings.Count(resumeBody, "id: 3\n") != 1 {
		t.Fatalf("unexpected resume body:\n%s", resumeBody)
	}
}
