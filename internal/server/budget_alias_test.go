package server

import (
	"context"
	"testing"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

func TestTokenBudgetUpperBound_AliasResolutionAndZeroCostAttested(t *testing.T) {
	ctx := context.Background()
	repo := storage.NewMemoryRepository()

	// Seed an expensive frontier model in global catalog so catalogMax is huge ($100/1M)
	if err := repo.UpsertGlobalModel(ctx, &domain.GlobalModel{
		ID:                      "openai/frontier-expensive",
		Provider:                domain.ProviderOpenAI,
		ModelName:               "frontier-expensive",
		MaxInputTokens:          128000,
		MaxOutputTokens:         16384,
		InputCostMicrosPer1M:    100_000_000,
		OutputCostMicrosPer1M:   100_000_000,
		PricingStatus:           domain.PricingStatusVerified,
		PricingProvenanceSource: "https://openai.com/api/pricing/",
	}); err != nil {
		t.Fatalf("seed frontier model: %v", err)
	}

	// Seed a free self-hosted attested Ollama model ($0/1M)
	if err := repo.UpsertGlobalModel(ctx, &domain.GlobalModel{
		ID:                      "ollama/qwen2.5:0.5b",
		Provider:                domain.ProviderOllama,
		ModelName:               "qwen2.5:0.5b",
		MaxInputTokens:          32768,
		MaxOutputTokens:         8192,
		InputCostMicrosPer1M:    0,
		OutputCostMicrosPer1M:   0,
		PricingStatus:           domain.PricingStatusVerified,
		PricingProvenanceSource: "self-hosted-ollama-default",
	}); err != nil {
		t.Fatalf("seed ollama model: %v", err)
	}

	// Create custom alias "ollama-real-qwen" pointing only to ollama/qwen2.5:0.5b
	mg := &domain.ModelGroup{
		ID:              "mg-local-qwen",
		OrgID:           "org-1",
		Alias:           "ollama-real-qwen",
		RoutingStrategy: domain.StrategyRoundRobin,
		IsActive:        true,
	}
	if err := repo.CreateModelGroup(ctx, mg); err != nil {
		t.Fatalf("create model group: %v", err)
	}
	if err := repo.CreateDeployment(ctx, &domain.Deployment{
		ID:            "dep-local-qwen",
		ModelGroupID:  mg.ID,
		GlobalModelID: "ollama/qwen2.5:0.5b",
		Status:        domain.DeploymentStatusActive,
	}); err != nil {
		t.Fatalf("create deployment: %v", err)
	}

	// Create cyclic fallback pair to prove cycle safety
	mgA := &domain.ModelGroup{ID: "mg-cycle-a", OrgID: "org-1", Alias: "cycle-a", FallbackGroupIDs: []string{"cycle-b"}, IsActive: true}
	mgB := &domain.ModelGroup{ID: "mg-cycle-b", OrgID: "org-1", Alias: "cycle-b", FallbackGroupIDs: []string{"cycle-a"}, IsActive: true}
	_ = repo.CreateModelGroup(ctx, mgA)
	_ = repo.CreateModelGroup(ctx, mgB)
	_ = repo.CreateDeployment(ctx, &domain.Deployment{ID: "dep-ca", ModelGroupID: mgA.ID, GlobalModelID: "ollama/qwen2.5:0.5b", Status: domain.DeploymentStatusActive})

	s := &GatewayServer{serverInfra: serverInfra{repo: repo}, serverFinOpsObs: serverFinOpsObs{budgetStats: &budgetLookupStats{}}}

	// 1. Canonical alias "qwen2.5:0.5b" with attested $0 pricing admits budget-neutrally (0 micros, not 503!)
	boundCanon, err := s.tokenBudgetUpperBound(ctx, "org-1", "qwen2.5:0.5b", 100, 32)
	if err != nil {
		t.Fatalf("canonical attested $0 model failed: %v", err)
	}
	if boundCanon != 0 {
		t.Fatalf("canonical attested $0 bound = %d, want 0", boundCanon)
	}

	// 2. Custom alias "ollama-real-qwen" resolves its actual deployment (0 micros), NOT catalogMax (~13,200 micros)!
	boundAlias, err := s.tokenBudgetUpperBound(ctx, "org-1", "ollama-real-qwen", 100, 32)
	if err != nil {
		t.Fatalf("custom alias bound failed: %v", err)
	}
	if boundAlias != 0 {
		t.Fatalf("custom alias bound = %d, want 0 (must not over-reserve catalogMax)", boundAlias)
	}

	// 3. Second call hits alias cache without re-resolving
	beforeHits := s.budgetStats.AliasCacheHits.Load()
	boundAlias2, err := s.tokenBudgetUpperBound(ctx, "org-1", "ollama-real-qwen", 100, 32)
	if err != nil || boundAlias2 != 0 {
		t.Fatalf("cached alias bound = (%d, %v), want (0, nil)", boundAlias2, err)
	}
	if s.budgetStats.AliasCacheHits.Load() <= beforeHits {
		t.Fatal("expected second alias resolution to hit aliasBudgetCache")
	}

	// 4. Org isolation: org-2 cannot see org-1's alias
	if _, err := s.tokenBudgetUpperBound(ctx, "org-2", "ollama-real-qwen", 100, 32); err == nil {
		t.Fatal("expected org-2 lookup of org-1 alias to fail")
	}

	// 5. Fallback cycle terminates cleanly
	boundCycle, err := s.tokenBudgetUpperBound(ctx, "org-1", "cycle-a", 100, 32)
	if err != nil || boundCycle != 0 {
		t.Fatalf("cyclic alias bound = (%d, %v), want (0, nil)", boundCycle, err)
	}
}
