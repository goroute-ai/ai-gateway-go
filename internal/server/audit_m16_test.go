package server

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/adapter"
	"github.com/goroute-ai/ai-gateway-go/internal/auth"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

type auditM16Repository struct {
	*storage.MemoryRepository
	failStart  bool
	failSettle bool
}

func (r *auditM16Repository) StartStreamAccounting(ctx context.Context, session *domain.StreamAccountingSession) error {
	if r.failStart {
		return errors.New("injected stream start failure")
	}
	return r.MemoryRepository.StartStreamAccounting(ctx, session)
}

func (r *auditM16Repository) SettleStreamAccounting(ctx context.Context, session *domain.StreamAccountingSession) error {
	if r.failSettle {
		return errors.New("injected stream settle failure")
	}
	return r.MemoryRepository.SettleStreamAccounting(ctx, session)
}

func TestAuditM16DatabaseFailureBeforeFirstByte(t *testing.T) {
	repo := &auditM16Repository{MemoryRepository: storage.NewMemoryRepository(), failStart: true}
	s, _, _, _, org := setupBudgetSettlementServer(t, &budgetStreamTestAdapter{})
	s.repo = repo
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"model":"gpt-4.1","stream":true,"messages":[{"role":"user","content":"hello"}]}`))
	req = req.WithContext(auth.WithIdentity(req.Context(), &domain.IdentityContext{OrgID: org.ID, VirtualKeyID: "vk-m16-start"}))
	rec := httptest.NewRecorder()
	s.handleChatCompletions(rec, req)
	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "stream_accounting_unavailable") {
		t.Fatalf("expected fail-closed accounting start, got %d %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "text/event-stream") || strings.Contains(rec.Body.String(), "data:") {
		t.Fatalf("content emitted before accounting start persisted: %s", rec.Body.String())
	}
}

func TestAuditM16DatabaseFailureAfterFirstByte(t *testing.T) {
	repo := &auditM16Repository{MemoryRepository: storage.NewMemoryRepository(), failSettle: true}
	adapter := &budgetStreamTestAdapter{onStreamFn: func(ctx context.Context, emit adapter.StreamChunkHandler) error {
		return emit(&domain.CanonicalStreamChunk{Choices: []domain.CanonicalStreamChoice{{Delta: domain.CanonicalStreamDelta{Content: "partial"}}}})
	}}
	s, _, _, _, org := setupBudgetSettlementServer(t, adapter)
	s.repo = repo
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"model":"gpt-4.1","stream":true,"messages":[{"role":"user","content":"hello"}]}`))
	req = req.WithContext(auth.WithIdentity(req.Context(), &domain.IdentityContext{OrgID: org.ID, VirtualKeyID: "vk-m16-settle"}))
	rec := httptest.NewRecorder()
	s.handleChatCompletions(rec, req)
	body := rec.Body.String()
	if !strings.Contains(body, "partial") || !strings.Contains(body, "stream_accounting_unavailable") {
		t.Fatalf("expected partial content and explicit settlement error, got %s", body)
	}
}

type auditM16DeadlineWriter struct {
	rec       *httptest.ResponseRecorder
	deadlines []time.Time
}

func (w *auditM16DeadlineWriter) Header() http.Header         { return w.rec.Header() }
func (w *auditM16DeadlineWriter) Write(p []byte) (int, error) { return w.rec.Write(p) }
func (w *auditM16DeadlineWriter) WriteHeader(code int)        { w.rec.WriteHeader(code) }
func (w *auditM16DeadlineWriter) Flush()                      {}
func (w *auditM16DeadlineWriter) SetWriteDeadline(deadline time.Time) error {
	w.deadlines = append(w.deadlines, deadline)
	return nil
}

func TestAuditM16ActiveStreamBeyondOldDeadline(t *testing.T) {
	now := time.Now()
	underlying := &auditM16DeadlineWriter{rec: httptest.NewRecorder()}
	wrapped := newProgressDeadlineWriter(underlying, 50*time.Millisecond).(*progressDeadlineWriter)
	wrapped.now = func() time.Time { return now }
	if _, err := wrapped.Write([]byte("first")); err != nil {
		t.Fatal(err)
	}
	now = now.Add(200 * time.Millisecond)
	wrapped.Flush()
	if len(underlying.deadlines) != 2 || !underlying.deadlines[1].After(underlying.deadlines[0]) {
		t.Fatalf("write deadline was not refreshed on stream progress: %+v", underlying.deadlines)
	}
	if got := underlying.deadlines[1].Sub(now); got != 50*time.Millisecond {
		t.Fatalf("unexpected refreshed deadline: %s", got)
	}
}
