package a2a

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/a2a/pb"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/logger"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

type persistCallObservation struct {
	hasDeadline bool
	deadline    time.Time
	ctxErr      error
	state       string
}

type failingTaskStateRepo struct {
	storage.Repository

	mu           sync.Mutex
	updateErr    error
	observations []persistCallObservation
}

func (r *failingTaskStateRepo) UpdateA2ATaskState(ctx context.Context, id, state, outputMessageJSON string, costDeltaMicros int64) error {
	if state != domain.A2ATaskStateFailed {
		return r.Repository.UpdateA2ATaskState(ctx, id, state, outputMessageJSON, costDeltaMicros)
	}
	deadline, hasDeadline := ctx.Deadline()
	r.mu.Lock()
	r.observations = append(r.observations, persistCallObservation{
		hasDeadline: hasDeadline,
		deadline:    deadline,
		ctxErr:      ctx.Err(),
		state:       state,
	})
	err := r.updateErr
	r.mu.Unlock()
	if err != nil {
		return err
	}
	return r.Repository.UpdateA2ATaskState(ctx, id, state, outputMessageJSON, costDeltaMicros)
}

func (r *failingTaskStateRepo) snapshot() []persistCallObservation {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]persistCallObservation, len(r.observations))
	copy(out, r.observations)
	return out
}

func assertSingleBoundedFailedPersist(t *testing.T, repo *failingTaskStateRepo, router *RouterService) {
	t.Helper()

	obs := repo.snapshot()
	if len(obs) != 1 {
		t.Fatalf("expected 1 UpdateA2ATaskState call, got %d", len(obs))
	}
	if !obs[0].hasDeadline {
		t.Fatalf("expected UpdateA2ATaskState context to have a bounded deadline")
	}
	remaining := time.Until(obs[0].deadline)
	if remaining <= 0 || remaining > failedTaskStatePersistTimeout+time.Second {
		t.Fatalf("expected deadline within (0, %v], got remaining=%v", failedTaskStatePersistTimeout+time.Second, remaining)
	}
	if obs[0].ctxErr != nil {
		t.Fatalf("expected non-canceled persist context, got %v", obs[0].ctxErr)
	}
	if obs[0].state != domain.A2ATaskStateFailed {
		t.Fatalf("expected state %q, got %q", domain.A2ATaskStateFailed, obs[0].state)
	}
	if got := router.TaskStatePersistErrors(); got != 1 {
		t.Fatalf("expected TaskStatePersistErrors() == 1, got %d", got)
	}
}

func TestSendStreamingMessage_PersistFailedTaskState_CallerCanceled(t *testing.T) {
	var nilRouter *RouterService
	if got := nilRouter.TaskStatePersistErrors(); got != 0 {
		t.Fatalf("expected 0 persist errors for nil RouterService, got %d", got)
	}

	var logBuf bytes.Buffer
	prevLogger := logger.L()
	logger.SetGlobal(slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { logger.SetGlobal(prevLogger) })

	repo := &failingTaskStateRepo{
		Repository: storage.NewMemoryRepository(),
		updateErr:  errors.New("synthetic postgres write timeout"),
	}
	router := newTestStreamingRouter(t, repo)

	upstreamStarted := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		if flusher, ok := w.(http.Flusher); ok {
			flusher.Flush()
		}
		close(upstreamStarted)
		<-r.Context().Done()
	}))
	defer upstream.Close()

	if err := repo.CreateA2AAgent(t.Context(), &domain.A2AAgent{
		ID:            "ag-cancel",
		OrgID:         "org-1",
		Name:          "Cancel Stream Agent",
		Slug:          "cancel-agent",
		EndpointURL:   upstream.URL + "/message:send",
		AgentCardJSON: `{"name":"Cancel Stream Agent","capabilities":{"streaming":true}}`,
		IsActive:      true,
	}); err != nil {
		t.Fatalf("CreateA2AAgent: %v", err)
	}

	reqCtx, cancelReq := context.WithCancel(t.Context())
	defer cancelReq()

	go func() {
		<-upstreamStarted
		cancelReq()
	}()

	idCtx := &domain.IdentityContext{OrgID: "org-1", VirtualKeyID: "vk-1"}
	req := &pb.SendMessageRequest{
		Message: &pb.Message{
			Role:  pb.Role_ROLE_USER,
			Parts: []*pb.Part{{Content: &pb.Part_Text{Text: "trigger cancel"}}},
		},
	}

	_, err := router.SendStreamingMessage(reqCtx, idCtx, "cancel-agent", req, StreamOptions{}, nil)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}

	assertSingleBoundedFailedPersist(t, repo, router)
	if !strings.Contains(logBuf.String(), "failed to persist A2A task failed state") {
		t.Fatalf("expected structured error log for failed task state persistence, got %q", logBuf.String())
	}
}

func TestSendStreamingMessage_PersistFailedTaskState_UpstreamError(t *testing.T) {
	repo := &failingTaskStateRepo{
		Repository: storage.NewMemoryRepository(),
		updateErr:  errors.New("synthetic db unavailable"),
	}
	router := newTestStreamingRouter(t, repo)

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "upstream failure", http.StatusBadGateway)
	}))
	defer upstream.Close()

	if err := repo.CreateA2AAgent(t.Context(), &domain.A2AAgent{
		ID:            "ag-fail",
		OrgID:         "org-1",
		Name:          "Fail Stream Agent",
		Slug:          "fail-agent",
		EndpointURL:   upstream.URL + "/message:send",
		AgentCardJSON: `{"name":"Fail Stream Agent","capabilities":{"streaming":true}}`,
		IsActive:      true,
	}); err != nil {
		t.Fatalf("CreateA2AAgent: %v", err)
	}

	idCtx := &domain.IdentityContext{OrgID: "org-1", VirtualKeyID: "vk-1"}
	req := &pb.SendMessageRequest{
		Message: &pb.Message{
			Role:  pb.Role_ROLE_USER,
			Parts: []*pb.Part{{Content: &pb.Part_Text{Text: "trigger upstream 502"}}},
		},
	}

	if _, err := router.SendStreamingMessage(t.Context(), idCtx, "fail-agent", req, StreamOptions{}, nil); err == nil {
		t.Fatalf("expected upstream stream error, got nil")
	}

	assertSingleBoundedFailedPersist(t, repo, router)
}
