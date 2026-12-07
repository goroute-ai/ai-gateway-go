package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/server"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

type staticTestPreRouter struct {
	name   string
	target string
}

func (s staticTestPreRouter) Name() string { return s.name }

func (s staticTestPreRouter) Route(_ context.Context, _ string, _ *domain.CanonicalChatRequest) (string, string, float64, error) {
	return s.target, "smart_rag", 1.0, nil
}

func setupChatCacheScopeTestGateway(t *testing.T, upstreamURL string) *server.GatewayServer {
	t.Helper()

	cfg := defaultTestConfig()
	cfg.Server.Environment = "test"
	cfg.Cache.Enabled = true
	cfg.Cache.Type = config.CacheTypeLocal
	cfg.Security.Network.OutboundSSRF.AllowPrivateNetworks = true
	cfg.Security.Network.OutboundSSRF.AllowInsecureHTTP = true

	repo := storage.NewMemoryRepository()
	gw, err := server.New(cfg, repo, nil, nil)
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	t.Cleanup(func() { gw.Shutdown(context.Background()) })
	if err := gw.Bootstrap(t.Context()); err != nil {
		t.Fatalf("server.Bootstrap: %v", err)
	}

	ctx := context.Background()
	orgID := "org_default"
	credID := seedChatCacheOpenAICredential(t, gw, cfg.Auth.MasterAdminKey, orgID, upstreamURL)

	gm := &domain.GlobalModel{
		ID:                "openai/gpt-4o-mini",
		Provider:          domain.ProviderOpenAI,
		ModelName:         "gpt-4o-mini",
		SupportsInference: true,
	}
	if err := repo.UpsertGlobalModel(ctx, gm); err != nil {
		t.Fatalf("UpsertGlobalModel: %v", err)
	}
	for _, alias := range []string{"rag-fast", "rag-synthesis"} {
		mg := &domain.ModelGroup{
			ID:              "mg_" + alias,
			OrgID:           orgID,
			Alias:           alias,
			RoutingStrategy: domain.StrategyWeightedShuffle,
			IsActive:        true,
		}
		if err := repo.CreateModelGroup(ctx, mg); err != nil {
			t.Fatalf("CreateModelGroup(%s): %v", alias, err)
		}
		dep := &domain.Deployment{
			ID:            "dep_" + alias,
			ModelGroupID:  mg.ID,
			GlobalModelID: gm.ID,
			CredentialID:  credID,
			Weight:        1,
			Status:        domain.DeploymentStatusActive,
		}
		if err := repo.CreateDeployment(ctx, dep); err != nil {
			t.Fatalf("CreateDeployment(%s): %v", alias, err)
		}
	}

	// Register a custom non-"router/" virtual alias on the PreRouterRegistry.
	gw.IntelligentRouter().PreRouters().Register(staticTestPreRouter{
		name:   "smart_rag_router",
		target: "rag-fast",
	})
	gw.IntelligentRouter().PreRouters().RegisterAlias("smart-rag", "smart_rag_router")

	for _, teamID := range []string{"team_alpha", "team_beta"} {
		if err := repo.CreateTeam(ctx, &domain.Team{
			ID:       teamID,
			OrgID:    orgID,
			Name:     teamID,
			IsActive: true,
		}); err != nil {
			t.Fatalf("CreateTeam(%s): %v", teamID, err)
		}
	}
	return gw
}

func seedChatCacheOpenAICredential(t *testing.T, gw *server.GatewayServer, adminKey, orgID, upstreamURL string) string {
	t.Helper()
	credPayload, _ := json.Marshal(map[string]any{
		"org_id":   orgID,
		"provider": "openai",
		"name":     "cache-test-openai",
		"base_url": upstreamURL,
		"api_key":  "test-openai-key",
	})
	credReq := httptest.NewRequest(http.MethodPost, "/admin/v1/credentials", bytes.NewReader(credPayload))
	credReq.Header.Set("Authorization", "Bearer "+adminKey)
	credReq.Header.Set("Content-Type", "application/json")
	credRec := httptest.NewRecorder()
	gw.Handler().ServeHTTP(credRec, credReq)
	if credRec.Code != http.StatusCreated {
		t.Fatalf("create credential status=%d body=%s", credRec.Code, credRec.Body.String())
	}
	var cred struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(credRec.Body.Bytes(), &cred); err != nil || cred.ID == "" {
		t.Fatalf("decode credential id: %v (%s)", err, credRec.Body.String())
	}
	return cred.ID
}

func issueScopedTestKey(t *testing.T, gw *server.GatewayServer, name, teamID string, allowedModels []string) string {
	t.Helper()
	vk, err := gw.AuthService().IssueVirtualKey(context.Background(), &domain.VirtualKey{
		Name:          name,
		OrgID:         "org_default",
		TeamID:        teamID,
		Role:          domain.RoleDeveloper,
		AllowedModels: allowedModels,
	})
	if err != nil {
		t.Fatalf("issue %s: %v", name, err)
	}
	return vk.RawKey
}

func TestChatCache_TeamIsolationAndCustomPreRouterAliasScope(t *testing.T) {
	var upstreamCalls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := upstreamCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"id":"chatcmpl-%d","object":"chat.completion","created":1730000000,"model":"gpt-4o-mini","choices":[{"index":0,"message":{"role":"assistant","content":"answer-%d"},"finish_reason":"stop"}],"usage":{"prompt_tokens":10,"completion_tokens":5,"total_tokens":15}}`, n, n)
	}))
	defer upstream.Close()

	gw := setupChatCacheScopeTestGateway(t, upstream.URL)
	teamAKey := issueScopedTestKey(t, gw, "team-a-fast", "team_alpha", []string{"rag-fast", "smart-rag"})
	teamBKey := issueScopedTestKey(t, gw, "team-b-fast", "team_beta", []string{"rag-fast", "smart-rag"})
	teamAWideKey := issueScopedTestKey(t, gw, "team-a-wide", "team_alpha", []string{"rag-fast", "rag-synthesis", "smart-rag"})

	sendChat := func(rawKey, model string) (string, string) {
		t.Helper()
		payload := map[string]any{
			"model":       model,
			"temperature": 0,
			"messages":    []map[string]string{{"role": "user", "content": "same prompt"}},
		}
		body, _ := json.Marshal(payload)
		req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+rawKey)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		gw.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("model=%s status=%d body=%s", model, rec.Code, rec.Body.String())
		}
		var out struct {
			Choices []struct {
				Message struct {
					Content string `json:"content"`
				} `json:"message"`
			} `json:"choices"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || len(out.Choices) == 0 {
			t.Fatalf("decode response: %v (%s)", err, rec.Body.String())
		}
		return rec.Header().Get("X-Gateway-Cache"), out.Choices[0].Message.Content
	}

	// 1. Direct model alias: Team A warms cache, Team A second call hits, Team B MUST MISS.
	statusA1, ansA1 := sendChat(teamAKey, "rag-fast")
	if statusA1 != "MISS" {
		t.Fatalf("expected team A first direct-model call MISS, got %q", statusA1)
	}
	statusA2, ansA2 := sendChat(teamAKey, "rag-fast")
	if statusA2 != "HIT" || ansA2 != ansA1 {
		t.Fatalf("expected team A repeat direct-model call HIT with %q, got status=%q ans=%q", ansA1, statusA2, ansA2)
	}
	statusB1, ansB1 := sendChat(teamBKey, "rag-fast")
	if statusB1 != "MISS" || ansB1 == ansA1 {
		t.Fatalf("expected team B direct-model call to MISS and avoid cross-team cache hit, got status=%q ans=%q", statusB1, ansB1)
	}

	// 2. Custom non-"router/" PreRouterAlias: two keys in same team with distinct AllowedModels MUST NOT share cache.
	statusV1, ansV1 := sendChat(teamAKey, "smart-rag")
	if statusV1 != "MISS" {
		t.Fatalf("expected smart-rag first call MISS, got %q", statusV1)
	}
	statusV2, ansV2 := sendChat(teamAWideKey, "smart-rag")
	if statusV2 != "MISS" || ansV2 == ansV1 {
		t.Fatalf("expected smart-rag call with broader AllowedModels to MISS, got status=%q ans=%q", statusV2, ansV2)
	}
}
