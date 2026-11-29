package server

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/auth"
	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/orchestrator"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

func TestChatCompletionsStream_EmitsPreStreamMCPHeaders(t *testing.T) {
	ctx := context.Background()
	cfg := config.Default()
	cfg.Auth.MasterAdminKey = "sk-gw-master-mcp-stream-test"
	repo := storage.NewMemoryRepository()
	srv, err := New(cfg, repo, nil, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer srv.Shutdown(ctx)

	stubAdp := &stubToolAdapter{}
	srv.reg.Register(stubAdp)
	hub := &stubMCPHub{}
	srv.orchestrator = orchestrator.NewToolLoopOrchestrator(srv.reliability, hub, orchestrator.ExecutionBudgetPolicy{MaxLoopRounds: 5})

	_ = repo.CreateOrganization(ctx, &domain.Organization{ID: "org-mcp-stream", Name: "MCP Stream Org", IsActive: true})
	gm := &domain.GlobalModel{
		ID:                      "openai/gpt-4o-mini",
		Provider:                domain.ProviderOpenAI,
		ModelName:               "gpt-4o-mini",
		PricingStatus:           domain.PricingStatusVerified,
		PricingProvenanceSource: "https://openai.com/api/pricing/",
		InputCostMicrosPer1M:    150000,
		OutputCostMicrosPer1M:   600000,
		SupportedOperations:     []domain.OperationType{domain.OperationChat},
	}
	_ = repo.UpsertGlobalModel(ctx, gm)
	_ = repo.CreateModelGroup(ctx, &domain.ModelGroup{ID: "mg-mcp-stream", OrgID: "org-mcp-stream", Alias: "gpt-4o-mini", RoutingStrategy: domain.StrategyRoundRobin, IsActive: true})
	_ = repo.CreateDeployment(ctx, &domain.Deployment{ID: "dep-mcp-stream", ModelGroupID: "mg-mcp-stream", GlobalModelID: gm.ID, DeploymentName: "gpt-4o-mini", Status: domain.DeploymentStatusActive, GlobalModel: gm})

	rawVK := "sk-gw-mcpstream-vk-1234567890"
	_ = repo.CreateVirtualKey(ctx, &domain.VirtualKey{
		ID:               "vk-mcp-stream",
		OrgID:            "org-mcp-stream",
		KeyHash:          auth.HashKey(rawVK),
		KeyPrefix:        "sk-gw-mcps",
		AllowedModels:    []string{"*"},
		AllowedEndpoints: []string{"*"},
		IsActive:         true,
		CreatedAt:        time.Now().UTC(),
	})

	payload := `{
		"model":"gpt-4o-mini",
		"stream":true,
		"messages":[{"role":"user","content":"Check order ORD-1001"}],
		"tools":[{"type":"function","function":{"name":"lookup_order","parameters":{"type":"object"}}}]
	}`

	// 1. Streaming + server mode MUST emit X-Gateway-MCP-Tools-Executed and X-Gateway-MCP-Rounds BEFORE SSE flush (checked on rec.Result().Header!).
	reqSrv := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(payload))
	reqSrv.Header.Set("Authorization", "Bearer "+rawVK)
	reqSrv.Header.Set("X-Gateway-Tool-Execution", "server")
	recSrv := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recSrv, reqSrv)
	wireHdr := recSrv.Result().Header
	if recSrv.Code != http.StatusOK {
		t.Fatalf("streaming server mode failed: %d %s", recSrv.Code, recSrv.Body.String())
	}
	if got := wireHdr.Get("X-Gateway-MCP-Tools-Executed"); got != "lookup_order" {
		t.Fatalf("wire header X-Gateway-MCP-Tools-Executed = %q, want lookup_order", got)
	}
	if got := wireHdr.Get("X-Gateway-MCP-Rounds"); got != "2" {
		t.Fatalf("wire header X-Gateway-MCP-Rounds = %q, want 2", got)
	}

	// 2. Streaming + client mode MUST NOT emit X-Gateway-MCP-Tools-Executed.
	stubAdp.calls.Store(0)
	hub.callCount.Store(0)
	reqCli := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(payload))
	reqCli.Header.Set("Authorization", "Bearer "+rawVK)
	reqCli.Header.Set("X-Gateway-Tool-Execution", "client")
	recCli := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recCli, reqCli)
	if got := recCli.Result().Header.Get("X-Gateway-MCP-Tools-Executed"); got != "" {
		t.Fatalf("client mode must not emit X-Gateway-MCP-Tools-Executed, got %q", got)
	}
}

type stubModerationAdapter struct {
	stubToolAdapter
	lastReq *domain.CanonicalModerationRequest
}

func (a *stubModerationAdapter) Moderate(_ context.Context, _ *domain.Deployment, req *domain.CanonicalModerationRequest) (*domain.CanonicalModerationResponse, error) {
	a.lastReq = req
	return &domain.CanonicalModerationResponse{
		ID:       "modr-multimodal",
		Model:    req.Model,
		Provider: domain.ProviderOpenAI,
		Results:  []domain.ModerationResultItem{{Flagged: false}},
	}, nil
}

func TestModerations_MultimodalValidationAndPaidSettlement(t *testing.T) {
	ctx := context.Background()
	cfg := config.Default()
	cfg.Auth.MasterAdminKey = "sk-gw-master-mod-multimodal-test"
	repo := storage.NewMemoryRepository()
	srv, err := New(cfg, repo, nil, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	srv.StartWorkers(ctx)

	modAdp := &stubModerationAdapter{}
	srv.reg.Register(modAdp)

	_ = repo.CreateOrganization(ctx, &domain.Organization{ID: "org-mod-multimodal", Name: "Multimodal Moderation Org", IsActive: true})
	// Custom PAID moderation model ($500.00 / 1M input tokens = 500_000_000 micros/1M -> guarantees >0 settlement)
	paidModGM := &domain.GlobalModel{
		ID:                      "openai/custom-paid-mod",
		Provider:                domain.ProviderOpenAI,
		ModelName:               "custom-paid-mod",
		PricingStatus:           domain.PricingStatusCustom,
		PricingProvenanceSource: "enterprise-moderation-contract",
		InputCostMicrosPer1M:    500_000_000,
		SupportedOperations:     []domain.OperationType{domain.OperationModeration},
	}
	_ = repo.UpsertGlobalModel(ctx, paidModGM)
	_ = repo.CreateModelGroup(ctx, &domain.ModelGroup{ID: "mg-mod-multimodal", OrgID: "org-mod-multimodal", Alias: "custom-paid-mod", RoutingStrategy: domain.StrategyRoundRobin, IsActive: true})
	_ = repo.CreateDeployment(ctx, &domain.Deployment{ID: "dep-mod-multimodal", ModelGroupID: "mg-mod-multimodal", GlobalModelID: paidModGM.ID, DeploymentName: "custom-paid-mod", Status: domain.DeploymentStatusActive, GlobalModel: paidModGM})

	rawVK := "sk-gw-modmulti-vk-1234567890"
	_ = repo.CreateVirtualKey(ctx, &domain.VirtualKey{
		ID:               "vk-mod-multimodal",
		OrgID:            "org-mod-multimodal",
		KeyHash:          auth.HashKey(rawVK),
		KeyPrefix:        "sk-gw-modm",
		AllowedModels:    []string{"*"},
		AllowedEndpoints: []string{"*"},
		IsActive:         true,
		CreatedAt:        time.Now().UTC(),
	})

	callMod := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/v1/moderations", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+rawVK)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}

	// 1. Validation failures: http:// scheme rejected, non-image data URI rejected, >16 parts rejected, unsupported part type rejected
	badPayloads := []string{
		`{"model":"custom-paid-mod","input":[{"type":"image_url","image_url":{"url":"http://insecure.example.com/a.png"}}]}`,
		`{"model":"custom-paid-mod","input":[{"type":"image_url","image_url":{"url":"data:text/plain;base64,SGVsbG8="}}]}`,
		`{"model":"custom-paid-mod","input":[{"type":"audio","text":"bad"}]}`,
		`{"model":"custom-paid-mod","input":["mixed",{"type":"text","text":"nope"}]}`,
	}
	for i, bp := range badPayloads {
		if rec := callMod(bp); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "invalid_moderation_request") {
			t.Fatalf("badPayload[%d] expected 400 invalid_moderation_request, got %d %s", i, rec.Code, rec.Body.String())
		}
	}
	// >16 parts
	var tooMany strings.Builder
	tooMany.WriteString(`{"model":"custom-paid-mod","input":[`)
	for i := range 17 {
		if i > 0 {
			tooMany.WriteByte(',')
		}
		tooMany.WriteString(`{"type":"text","text":"part"}`)
	}
	tooMany.WriteString(`]}`)
	if rec := callMod(tooMany.String()); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on >16 parts, got %d %s", rec.Code, rec.Body.String())
	}

	// 2. Valid multimodal moderation (text + data:image/png + https://) succeeds AND settles non-zero paid cost!
	tinyPNG := "data:image/png;base64," + base64.StdEncoding.EncodeToString([]byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a})
	validMulti := `{"model":"custom-paid-mod","input":[{"type":"text","text":"Inspect this safe receipt image"},{"type":"image_url","image_url":{"url":"` + tinyPNG + `"}},{"type":"image_url","image_url":{"url":"https://cdn.example.com/receipt.png"}}]}`
	recOK := callMod(validMulti)
	if recOK.Code != http.StatusOK {
		t.Fatalf("expected 200 on multimodal moderation, got %d %s", recOK.Code, recOK.Body.String())
	}
	if modAdp.lastReq == nil || len(modAdp.lastReq.Parts) != 3 {
		t.Fatalf("expected 3 multimodal parts forwarded to adapter, got %+v", modAdp.lastReq)
	}
	if costHdr := recOK.Header().Get("X-Gateway-Cost-Micros"); costHdr == "" || costHdr == "0" {
		t.Fatalf("expected non-zero X-Gateway-Cost-Micros for paid moderation model, got %q", costHdr)
	}

	srv.Shutdown(ctx)
	sum, err := repo.GetSpendSummary(ctx, "org-mod-multimodal")
	if err != nil {
		t.Fatalf("GetSpendSummary: %v", err)
	}
	if sum.TotalCostMicros <= 0 || sum.UnpricedRequests != 0 {
		t.Fatalf("expected positive settled moderation spend and unpriced_requests=0, got %+v", sum)
	}
}
