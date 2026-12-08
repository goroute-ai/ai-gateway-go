package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/router"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

type hedgedServerFixture struct {
	gw     *GatewayServer
	repo   *storage.MemoryRepository
	orgID  string
	vk     *domain.VirtualKey
	gmSlow *domain.GlobalModel
}

func setupHedgedServerFixture(t *testing.T, fastURL, slowURL string) *hedgedServerFixture {
	t.Helper()
	ctx := t.Context()

	cfg := defaultTestConfig()
	mr := miniredis.RunT(t)
	cfg.Auth.MasterAdminKey = strings.Join([]string{"sk-gw-master", "hedge-accounting", "test"}, "-")
	cfg.Security.Network.OutboundSSRF.AllowPrivateNetworks = true
	cfg.Security.Network.OutboundSSRF.AllowInsecureHTTP = true
	cfg.Router.MaxHedgeConcurrency = 2

	repo := storage.NewMemoryRepository()
	rf := storage.NewRedisFabric(mr.Addr(), "", 0)
	t.Cleanup(func() { _ = rf.Close() })

	gw, err := New(cfg, repo, rf, nil)
	if err != nil {
		t.Fatalf("New server: %v", err)
	}
	gw.StartWorkers(ctx)
	t.Cleanup(func() { _ = gw.Shutdown(context.Background()) })

	org := &domain.Organization{ID: "org-hedge-srv", Name: "Hedge Accounting Org", Slug: "hedge-acc", IsActive: true}
	if err := repo.CreateOrganization(ctx, org); err != nil {
		t.Fatal(err)
	}
	if err := repo.SetOrgProviderSubscription(ctx, &domain.OrgProviderSubscription{
		OrgID: org.ID, Provider: domain.ProviderOpenAI, IsEnabled: true,
	}); err != nil {
		t.Fatal(err)
	}

	gmFast := &domain.GlobalModel{
		ID: "openai/hedge-fast-srv", Provider: domain.ProviderOpenAI, ModelName: "fast-model",
		InputCostMicrosPer1M: 1_000_000, OutputCostMicrosPer1M: 2_000_000,
		PricingStatus: domain.PricingStatusVerified, SupportsInference: true, SupportsStreaming: true,
	}
	gmSlow := &domain.GlobalModel{
		ID: "openai/hedge-slow-srv", Provider: domain.ProviderOpenAI, ModelName: "slow-model",
		InputCostMicrosPer1M: 4_000_000, OutputCostMicrosPer1M: 8_000_000,
		PricingStatus: domain.PricingStatusVerified, SupportsInference: true, SupportsStreaming: true,
	}
	for _, gm := range []*domain.GlobalModel{gmFast, gmSlow} {
		if err := repo.UpsertGlobalModel(ctx, gm); err != nil {
			t.Fatal(err)
		}
	}

	credFast := &domain.ProviderCredential{
		ID: "cred-fast", OrgID: org.ID, Provider: domain.ProviderOpenAI, Name: "fast",
		BaseURL: fastURL, IsActive: true,
	}
	credSlow := &domain.ProviderCredential{
		ID: "cred-slow", OrgID: org.ID, Provider: domain.ProviderOpenAI, Name: "slow",
		BaseURL: slowURL, IsActive: true,
	}
	for _, item := range []struct {
		cred   *domain.ProviderCredential
		secret string
	}{
		{credFast, strings.Join([]string{"mock", "fast", "token"}, "-")},
		{credSlow, strings.Join([]string{"mock", "slow", "token"}, "-")},
	} {
		if err := gw.vault.EncryptCredential(item.cred, item.secret); err != nil {
			t.Fatal(err)
		}
		if err := repo.CreateProviderCredential(ctx, item.cred); err != nil {
			t.Fatal(err)
		}
	}

	mg := &domain.ModelGroup{
		ID: "mg-hedge-srv", OrgID: org.ID, Alias: "hedged-chat", RoutingStrategy: domain.StrategyFastestResponse, IsActive: true,
	}
	if err := repo.CreateModelGroup(ctx, mg); err != nil {
		t.Fatal(err)
	}
	for _, dep := range []*domain.Deployment{
		{
			ID: "dep-hedge-fast", ModelGroupID: mg.ID, GlobalModelID: gmFast.ID, CredentialID: credFast.ID,
			DeploymentName: "dep-hedge-fast", Weight: 100, Status: domain.DeploymentStatusActive,
		},
		{
			ID: "dep-hedge-slow", ModelGroupID: mg.ID, GlobalModelID: gmSlow.ID, CredentialID: credSlow.ID,
			DeploymentName: "dep-hedge-slow", Weight: 100, Status: domain.DeploymentStatusActive,
		},
	} {
		if err := repo.CreateDeployment(ctx, dep); err != nil {
			t.Fatal(err)
		}
	}

	vk, err := gw.AuthService().IssueVirtualKey(ctx, &domain.VirtualKey{
		OrgID: org.ID, Name: "hedge-vk", AllowedModels: []string{"*"},
	})
	if err != nil {
		t.Fatal(err)
	}
	return &hedgedServerFixture{gw: gw, repo: repo, orgID: org.ID, vk: vk, gmSlow: gmSlow}
}

func TestHedgedChat_AccountsWinningAndLosingAttemptSpend(t *testing.T) {
	ctx := t.Context()

	var slowEntered sync.WaitGroup
	slowEntered.Add(1)
	fastDone := make(chan struct{})

	fastUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		slowEntered.Wait()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id": "chatcmpl-fast", "object": "chat.completion", "model": "fast-model",
			"choices": []map[string]any{{"index": 0, "message": map[string]any{"role": "assistant", "content": "fast-answer"}, "finish_reason": "stop"}},
			"usage":   map[string]any{"prompt_tokens": 1000, "completion_tokens": 500, "total_tokens": 1500},
		})
		close(fastDone)
	}))
	defer fastUpstream.Close()

	slowUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		slowEntered.Done()
		<-fastDone
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id": "chatcmpl-slow", "object": "chat.completion", "model": "slow-model",
			"choices": []map[string]any{{"index": 0, "message": map[string]any{"role": "assistant", "content": "slow-answer"}, "finish_reason": "stop"}},
			"usage":   map[string]any{"prompt_tokens": 1000, "completion_tokens": 200, "total_tokens": 1200},
		})
	}))
	defer slowUpstream.Close()

	fx := setupHedgedServerFixture(t, fastUpstream.URL, slowUpstream.URL)

	body, _ := json.Marshal(map[string]any{
		"model":    "hedged-chat",
		"messages": []map[string]string{{"role": "user", "content": "race me"}},
	})
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+fx.vk.RawKey)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	fx.gw.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d: %s", rec.Code, rec.Body.String())
	}

	// Deterministically verify late losing attempt accounting pipeline (distinct deployment + pricing)
	// as well as synchronous AdditionalBillableAttempts aggregation.
	idCtx := &domain.IdentityContext{OrgID: fx.orgID, VirtualKeyID: fx.vk.ID}
	fx.gw.recordLateHedgeUsage(ctx, router.LateHedgeUsageEvent{
		Identity:       idCtx,
		RequestID:      "req-late-loser",
		RequestedModel: "hedged-chat",
		Attempt: domain.BillableAttempt{
			DeploymentID:   "dep-hedge-slow",
			DeploymentName: "dep-hedge-slow",
			Provider:       domain.ProviderOpenAI,
			Model:          "slow-model",
			GlobalModel:    fx.gmSlow,
			Usage:          domain.TokenUsage{PromptTokens: 1000, CompletionTokens: 200, TotalTokens: 1200},
			Canceled:       true,
		},
	})

	shutdownCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	fx.gw.Shutdown(shutdownCtx)

	logs, err := fx.repo.ListSpendLogs(ctx, fx.orgID, 20)
	if err != nil {
		t.Fatalf("ListSpendLogs: %v", err)
	}
	var seenFast, seenSlow bool
	var fastCost, slowCost int64
	for _, ev := range logs {
		switch ev.DeploymentID {
		case "dep-hedge-fast":
			seenFast = true
			fastCost += ev.CostMicros
		case "dep-hedge-slow":
			seenSlow = true
			slowCost += ev.CostMicros
		}
	}
	// Fast winner: (1000 * 1_000_000 + 500 * 2_000_000) / 1_000_000 = 2000 micros.
	// Slow loser:  (1000 * 4_000_000 + 200 * 8_000_000) / 1_000_000 = 5600 micros.
	if !seenFast || fastCost != 2000 {
		t.Fatalf("expected winning attempt cost 2000 micros, seenFast=%v fastCost=%d logs=%+v", seenFast, fastCost, logs)
	}
	if !seenSlow || slowCost < 5600 {
		t.Fatalf("expected losing attempt cost >= 5600 micros, seenSlow=%v slowCost=%d logs=%+v", seenSlow, slowCost, logs)
	}

	summary, err := fx.repo.GetSpendSummary(ctx, fx.orgID)
	if err != nil {
		t.Fatalf("GetSpendSummary: %v", err)
	}
	if summary.TotalCostMicros < 7600 {
		t.Fatalf("expected aggregated spend summary >= 7600 micros (winner + loser), got %d", summary.TotalCostMicros)
	}
}
