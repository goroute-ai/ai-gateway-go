package server

import (
	"bytes"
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
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

type failingStreamAccountingRepo struct {
	*storage.MemoryRepository
	failStart  bool
	failSettle bool
}

func (r *failingStreamAccountingRepo) StartStreamAccounting(ctx context.Context, session *domain.StreamAccountingSession) error {
	if r.failStart {
		return errors.New("stream accounting start unavailable")
	}
	return r.MemoryRepository.StartStreamAccounting(ctx, session)
}

func (r *failingStreamAccountingRepo) SettleStreamAccounting(ctx context.Context, session *domain.StreamAccountingSession) (domain.StreamSettlement, error) {
	if r.failSettle {
		return domain.StreamSettlement{}, errors.New("stream accounting settle unavailable")
	}
	return r.MemoryRepository.SettleStreamAccounting(ctx, session)
}

type streamDeadlineRecorder struct {
	*httptest.ResponseRecorder
	mu        sync.Mutex
	deadlines []time.Time
}

func (d *streamDeadlineRecorder) SetWriteDeadline(t time.Time) error {
	d.mu.Lock()
	d.deadlines = append(d.deadlines, t)
	d.mu.Unlock()
	return nil
}

func (d *streamDeadlineRecorder) Flush() {
	d.ResponseRecorder.Flush()
}

type streamTestFixture struct {
	gw   *GatewayServer
	repo *storage.MemoryRepository
	vk   *domain.VirtualKey
	org  *domain.Organization
}

func setupStreamAccountingFixture(t *testing.T, repo storage.Repository, mem *storage.MemoryRepository, upstreamURL string, depTimeoutMs int) *streamTestFixture {
	t.Helper()
	ctx := t.Context()

	mr := miniredis.RunT(t)
	cfg := defaultTestConfig()
	cfg.Auth.MasterAdminKey = strings.Join([]string{"sk-gw-master", "stream-acct", "test"}, "-")
	cfg.Security.Network.OutboundSSRF.AllowPrivateNetworks = true
	cfg.Security.Network.OutboundSSRF.AllowInsecureHTTP = true
	cfg.Server.WriteTimeout = 100 * time.Millisecond
	cfg.Providers.StreamIdleTimeout = 500 * time.Millisecond

	rf := storage.NewRedisFabric(mr.Addr(), "", 0)
	t.Cleanup(func() { _ = rf.Close() })

	gw, err := New(cfg, repo, rf, nil)
	if err != nil {
		t.Fatalf("New server: %v", err)
	}
	gw.StartWorkers(ctx)
	t.Cleanup(func() { _ = gw.Shutdown(context.Background()) })

	org := &domain.Organization{ID: "org-stream-srv", Name: "Stream Acct Org", Slug: "stream-acct", IsActive: true}
	if err := mem.CreateOrganization(ctx, org); err != nil {
		t.Fatal(err)
	}
	if err := mem.SetOrgProviderSubscription(ctx, &domain.OrgProviderSubscription{
		OrgID: org.ID, Provider: domain.ProviderOpenAI, IsEnabled: true,
	}); err != nil {
		t.Fatal(err)
	}

	gm := &domain.GlobalModel{
		ID:                    "openai/stream-test-model",
		Provider:              domain.ProviderOpenAI,
		ModelName:             "stream-test-model",
		InputCostMicrosPer1M:  1_000_000,
		OutputCostMicrosPer1M: 4_000_000,
		PricingStatus:         domain.PricingStatusVerified,
		SupportsInference:     true,
		SupportsStreaming:     true,
	}
	if err := mem.UpsertGlobalModel(ctx, gm); err != nil {
		t.Fatal(err)
	}
	cred := &domain.ProviderCredential{
		ID: "cred-stream-srv", OrgID: org.ID, Provider: domain.ProviderOpenAI, Name: "stream-cred",
		BaseURL: upstreamURL, IsActive: true,
	}
	if err := gw.vault.EncryptCredential(cred, strings.Join([]string{"mock", "stream", "token"}, "-")); err != nil {
		t.Fatal(err)
	}
	if err := mem.CreateProviderCredential(ctx, cred); err != nil {
		t.Fatal(err)
	}
	mg := &domain.ModelGroup{
		ID: "mg-stream-srv", OrgID: org.ID, Alias: "stream-alias",
		RoutingStrategy: domain.StrategyWeightedShuffle, IsActive: true,
	}
	if err := mem.CreateModelGroup(ctx, mg); err != nil {
		t.Fatal(err)
	}
	if err := mem.CreateDeployment(ctx, &domain.Deployment{
		ID: "dep-stream-srv", ModelGroupID: mg.ID, GlobalModelID: gm.ID, CredentialID: cred.ID,
		DeploymentName: "dep-stream-srv", Weight: 100, TimeoutMs: depTimeoutMs, Status: domain.DeploymentStatusActive,
	}); err != nil {
		t.Fatal(err)
	}
	vk, err := gw.AuthService().IssueVirtualKey(ctx, &domain.VirtualKey{
		OrgID: org.ID, Name: "stream-vk", AllowedModels: []string{"*"},
	})
	if err != nil {
		t.Fatal(err)
	}
	return &streamTestFixture{gw: gw, repo: mem, vk: vk, org: org}
}

func TestStreamAccounting_PartialOutputSettledOnMidStreamDisconnect(t *testing.T) {
	ctx := t.Context()
	chunkSent := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		flusher, _ := w.(http.Flusher)
		longText := strings.Repeat("token ", 40) // 240 chars -> ~60 estimated output tokens
		payload, _ := json.Marshal(map[string]any{
			"id": "chatcmpl-partial", "object": "chat.completion.chunk", "model": "stream-test-model",
			"choices": []map[string]any{{"index": 0, "delta": map[string]any{"content": longText}}},
		})
		_, _ = w.Write([]byte("data: " + string(payload) + "\n\n"))
		if flusher != nil {
			flusher.Flush()
		}
		close(chunkSent)
		<-r.Context().Done()
	}))
	defer srv.Close()

	mem := storage.NewMemoryRepository()
	fx := setupStreamAccountingFixture(t, mem, mem, srv.URL, 0)

	reqCtx, cancelReq := context.WithCancel(ctx)
	body, _ := json.Marshal(map[string]any{
		"model":    "stream-alias",
		"stream":   true,
		"messages": []map[string]string{{"role": "user", "content": "stream then disconnect"}},
	})
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader(body)).WithContext(reqCtx)
	req.Header.Set("Authorization", "Bearer "+fx.vk.RawKey)
	req.Header.Set("Content-Type", "application/json")

	go func() {
		<-chunkSent
		time.Sleep(25 * time.Millisecond)
		cancelReq()
	}()

	rec := httptest.NewRecorder()
	fx.gw.Handler().ServeHTTP(rec, req)

	shutdownCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	fx.gw.Shutdown(shutdownCtx)

	logs, err := mem.ListSpendLogs(ctx, fx.org.ID, 10)
	if err != nil || len(logs) == 0 {
		t.Fatalf("expected partial spend log on mid-stream disconnect, logs=%+v err=%v", logs, err)
	}
	if logs[0].Usage.CompletionTokens <= 0 || logs[0].CostMicros <= 0 {
		t.Fatalf("expected partial completion tokens and non-zero cost, got usage=%+v cost=%d", logs[0].Usage, logs[0].CostMicros)
	}
}

func TestStreamAccounting_ProgressingStreamOutlivesDeploymentTimeoutAndRefreshesDeadline(t *testing.T) {
	ctx := t.Context()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		flusher, _ := w.(http.Flusher)
		for _, tok := range []string{"one ", "two ", "three"} {
			time.Sleep(55 * time.Millisecond)
			payload, _ := json.Marshal(map[string]any{
				"id": "chatcmpl-prog", "object": "chat.completion.chunk", "model": "stream-test-model",
				"choices": []map[string]any{{"index": 0, "delta": map[string]any{"content": tok}}},
			})
			_, _ = w.Write([]byte("data: " + string(payload) + "\n\n"))
			if flusher != nil {
				flusher.Flush()
			}
		}
		_, _ = w.Write([]byte("data: [DONE]\n\n"))
		if flusher != nil {
			flusher.Flush()
		}
	}))
	defer srv.Close()

	mem := storage.NewMemoryRepository()
	// Deployment timeout is 120ms, total stream duration is ~165ms (>120ms), but per-chunk gap is 55ms (<120ms).
	fx := setupStreamAccountingFixture(t, mem, mem, srv.URL, 120)

	body, _ := json.Marshal(map[string]any{
		"model":    "stream-alias",
		"stream":   true,
		"messages": []map[string]string{{"role": "user", "content": "slow but progressing"}},
	})
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+fx.vk.RawKey)
	req.Header.Set("Content-Type", "application/json")
	rec := &streamDeadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
	fx.gw.Handler().ServeHTTP(rec, req)

	shutdownCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	fx.gw.Shutdown(shutdownCtx)

	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "three") || !strings.Contains(rec.Body.String(), "[DONE]") {
		t.Fatalf("expected progressing stream to finish past depTimeoutMs, status=%d body=%s", rec.Code, rec.Body.String())
	}
	if len(rec.deadlines) < 3 || !rec.deadlines[1].IsZero() {
		t.Fatalf("expected initial write deadline cleared before TTFT and refreshed on chunks, deadlines=%v", rec.deadlines)
	}
}

func TestStreamAccounting_DBFailureBeforeAndAfterFirstByteAndAbandonedRecovery(t *testing.T) {
	ctx := t.Context()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte("data: {\"id\":\"chatcmpl-db\",\"object\":\"chat.completion.chunk\",\"model\":\"stream-test-model\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"hi\"}}]}\n\n"))
		_, _ = w.Write([]byte("data: [DONE]\n\n"))
	}))
	defer srv.Close()

	// 1. Failure before first byte -> HTTP 503 JSON, no SSE started.
	mem1 := storage.NewMemoryRepository()
	failStartRepo := &failingStreamAccountingRepo{MemoryRepository: mem1, failStart: true}
	fx1 := setupStreamAccountingFixture(t, failStartRepo, mem1, srv.URL, 0)
	body, _ := json.Marshal(map[string]any{
		"model": "stream-alias", "stream": true,
		"messages": []map[string]string{{"role": "user", "content": "hi"}},
	})
	req1 := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader(body))
	req1.Header.Set("Authorization", "Bearer "+fx1.vk.RawKey)
	rec1 := httptest.NewRecorder()
	fx1.gw.Handler().ServeHTTP(rec1, req1)
	if rec1.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when start stream accounting fails, got %d: %s", rec1.Code, rec1.Body.String())
	}
	fx1.gw.Shutdown(ctx)

	// 2. Failure after first byte -> SSE error event, no [DONE].
	mem2 := storage.NewMemoryRepository()
	failSettleRepo := &failingStreamAccountingRepo{MemoryRepository: mem2, failSettle: true}
	fx2 := setupStreamAccountingFixture(t, failSettleRepo, mem2, srv.URL, 0)
	req2 := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader(body))
	req2.Header.Set("Authorization", "Bearer "+fx2.vk.RawKey)
	rec2 := httptest.NewRecorder()
	fx2.gw.Handler().ServeHTTP(rec2, req2)
	if !strings.Contains(rec2.Body.String(), "event: error") || !strings.Contains(rec2.Body.String(), "spend_persistence_unavailable") {
		t.Fatalf("expected SSE error event when settle fails, body=%s", rec2.Body.String())
	}
	fx2.gw.Shutdown(ctx)

	// 3. Abandoned session recovery emits non-zero conservative spend event.
	mem3 := storage.NewMemoryRepository()
	fx3 := setupStreamAccountingFixture(t, mem3, mem3, srv.URL, 0)
	stale := &domain.StreamAccountingSession{
		RequestID: "req-abandoned-crash", OrgID: fx3.org.ID, VirtualKeyID: fx3.vk.ID,
		Endpoint: "/v1/chat/completions", RequestedModel: "stream-alias",
		ReservationTokens: 500, CostMicros: 500,
	}
	if err := mem3.StartStreamAccounting(ctx, stale); err != nil {
		t.Fatal(err)
	}
	recovered, err := mem3.RecoverAbandonedStreamAccounting(ctx, time.Now().UTC().Add(time.Hour), 10)
	if err != nil || len(recovered) != 1 || recovered[0].CostMicros != 500 {
		t.Fatalf("expected abandoned recovery with cost 500, got %+v err=%v", recovered, err)
	}
	fx3.gw.Shutdown(ctx)
}

type failingOutboxRepo struct {
	*storage.MemoryRepository
	failEnqueue bool
}

func (r *failingOutboxRepo) EnqueueSpendEvent(ctx context.Context, ev domain.SpendEvent) error {
	if r.failEnqueue {
		return errors.New("spend outbox unavailable")
	}
	return r.MemoryRepository.EnqueueSpendEvent(ctx, ev)
}

func TestStreamAccounting_RecoveryEnqueuesBeforeMarkingAbandoned(t *testing.T) {
	ctx := t.Context()
	mem := storage.NewMemoryRepository()
	failRepo := &failingOutboxRepo{MemoryRepository: mem, failEnqueue: true}
	fx := setupStreamAccountingFixture(t, failRepo, mem, "http://127.0.0.1:1", 0)

	session := &domain.StreamAccountingSession{
		RequestID:         "req-recover-atomic",
		OrgID:             fx.org.ID,
		VirtualKeyID:      fx.vk.ID,
		Endpoint:          "/v1/chat/completions",
		RequestedModel:    "unpriced-stream-model",
		ReservationTokens: 120,
		CostMicros:        0,
	}
	if err := mem.StartStreamAccounting(ctx, session); err != nil {
		t.Fatal(err)
	}
	// Backdate UpdatedAt so ClaimStaleStreamAccountingSessions picks it up.
	stale, err := mem.ClaimStaleStreamAccountingSessions(ctx, time.Now().UTC().Add(time.Hour), 10)
	if err != nil || len(stale) != 1 {
		t.Fatalf("setup claim check failed: %+v err=%v", stale, err)
	}
	// Force stale age via helper sweep against a future cutoff by calling recover with direct repo state:
	// First attempt fails spend enqueue -> session MUST remain request_started.
	fx.gw.recoverAbandonedStreamAccountingBefore(ctx, time.Now().UTC().Add(time.Hour))
	afterFail, err := mem.GetStreamAccounting(ctx, session.RequestID)
	if err != nil || afterFail.Status != domain.StreamAccountingStarted {
		t.Fatalf("expected session to remain request_started when spend enqueue fails, got %+v err=%v", afterFail, err)
	}

	// Second attempt succeeds -> spend event enqueued with PricingStatusUnrecorded, then marked abandoned.
	failRepo.failEnqueue = false
	fx.gw.recoverAbandonedStreamAccountingBefore(ctx, time.Now().UTC().Add(time.Hour))
	afterOK, err := mem.GetStreamAccounting(ctx, session.RequestID)
	if err != nil || afterOK.Status != domain.StreamAccountingAbandoned {
		t.Fatalf("expected session marked abandoned after spend enqueue succeeded, got %+v err=%v", afterOK, err)
	}
	shutdownCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	fx.gw.Shutdown(shutdownCtx)
	logs, err := mem.ListSpendLogs(ctx, fx.org.ID, 10)
	if err != nil || len(logs) != 1 {
		t.Fatalf("expected 1 delivered recovery spend log, got %d err=%v", len(logs), err)
	}
	if logs[0].ID != session.RequestID+":rec" || logs[0].PricingStatus != domain.PricingStatusUnrecorded {
		t.Fatalf("unexpected recovery spend log: %+v", logs[0])
	}
}
