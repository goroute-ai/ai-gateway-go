package a2a

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

func TestNoRedisStreamSubscriberPollsAndTerminates(t *testing.T) {
	ctx := context.Background()
	repo := storage.NewMemoryRepository()
	task := &domain.A2ATask{
		ID:           "task_noredis",
		AgentID:      "agent_noredis",
		OrgID:        "org_noredis",
		VirtualKeyID: "vk_noredis",
		State:        domain.A2ATaskStateWorking,
		CreatedAt:    time.Now().UTC(),
		UpdatedAt:    time.Now().UTC(),
	}
	if err := repo.CreateA2ATask(ctx, task); err != nil {
		t.Fatal(err)
	}
	if _, err := repo.AppendA2ATaskEvent(ctx, task.ID, "status", `{"state":"submitted"}`); err != nil {
		t.Fatal(err)
	}

	identity := &domain.IdentityContext{OrgID: "org_noredis", VirtualKeyID: "vk_noredis"}
	recorder := httptest.NewRecorder()
	requestCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	request := httptest.NewRequest(http.MethodGet, "/tasks/"+task.ID+":subscribe", nil).WithContext(requestCtx)

	done := make(chan struct{})
	go func() {
		NewStreamSubscriber(repo, nil).SubscribeTaskStreamForAgent(recorder, request, identity, "agent_noredis", "agent", task.ID, domain.TaskVisibilityKeyStrict)
		close(done)
	}()

	time.Sleep(50 * time.Millisecond)
	if _, err := repo.AppendA2ATaskEvent(ctx, task.ID, "status", `{"state":"working"}`); err != nil {
		t.Fatal(err)
	}
	if _, err := repo.AppendA2ATaskEvent(ctx, task.ID, "status", `{"state":"completed"}`); err != nil {
		t.Fatal(err)
	}
	if err := repo.UpdateA2ATaskState(ctx, task.ID, domain.A2ATaskStateCompleted, `{}`, 0); err != nil {
		t.Fatal(err)
	}

	select {
	case <-done:
	case <-time.After(4 * time.Second):
		t.Fatal("no-Redis SSE subscriber did not terminate on terminal task state")
	}

	body := recorder.Body.String()
	for _, id := range []string{"id: 1\n", "id: 2\n", "id: 3\n"} {
		if count := strings.Count(body, id); count != 1 {
			t.Fatalf("%q occurred %d times in body:\n%s", id, count, body)
		}
	}
	if strings.Contains(body, `"event_id"`) {
		t.Fatalf("SSE must emit raw event payloads, not Redis envelopes:\n%s", body)
	}
}
