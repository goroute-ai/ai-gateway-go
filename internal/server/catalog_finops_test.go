package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/auth"
	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

func TestAdminCatalogueCRUD_AndStaleAndImportGuard(t *testing.T) {
	ctx := context.Background()
	cfg := config.Default()
	cfg.Auth.MasterAdminKey = "sk-gw-master-cat-crud-test"
	repo := storage.NewMemoryRepository()
	srv, err := New(cfg, repo, nil, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer srv.Shutdown(ctx)

	// 1. POST /admin/v1/catalogue/import with custom body -> 400 import_body_not_supported
	reqImpBad := httptest.NewRequest(http.MethodPost, "/admin/v1/catalogue/import", strings.NewReader(`{"models":[{"id":"custom/x"}]}`))
	reqImpBad.Header.Set("Authorization", "Bearer "+cfg.Auth.MasterAdminKey)
	recImpBad := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recImpBad, reqImpBad)
	if recImpBad.Code != http.StatusBadRequest || !strings.Contains(recImpBad.Body.String(), "import_body_not_supported") {
		t.Fatalf("expected 400 import_body_not_supported, got %d %s", recImpBad.Code, recImpBad.Body.String())
	}

	// 2. Create custom model without provenance when verified -> 400 missing_pricing_provenance
	reqNoProv := httptest.NewRequest(http.MethodPost, "/admin/v1/catalogue/models", strings.NewReader(`{"provider":"openai","model_name":"ft-no-prov","pricing_status":"verified","input_cost_micros_per_1m":1000}`))
	reqNoProv.Header.Set("Authorization", "Bearer "+cfg.Auth.MasterAdminKey)
	recNoProv := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recNoProv, reqNoProv)
	if recNoProv.Code != http.StatusBadRequest || !strings.Contains(recNoProv.Body.String(), "missing_pricing_provenance") {
		t.Fatalf("expected 400 missing_pricing_provenance, got %d %s", recNoProv.Code, recNoProv.Body.String())
	}

	// 3. Create custom model -> 201 Created
	createBody := `{
		"provider":"openai",
		"model_name":"my-custom-ft-v1",
		"display_name":"My Custom FT",
		"input_cost_micros_per_1m":500000,
		"output_cost_micros_per_1m":1500000,
		"pricing_status":"custom",
		"pricing_provenance_source":"internal-finops-sheet",
		"pricing_effective_date":"2026-11-29"
	}`
	reqCreate := httptest.NewRequest(http.MethodPost, "/admin/v1/catalogue/models", strings.NewReader(createBody))
	reqCreate.Header.Set("Authorization", "Bearer "+cfg.Auth.MasterAdminKey)
	recCreate := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recCreate, reqCreate)
	if recCreate.Code != http.StatusCreated {
		t.Fatalf("expected 201 Created, got %d %s", recCreate.Code, recCreate.Body.String())
	}
	var created domain.GlobalModel
	if err := json.Unmarshal(recCreate.Body.Bytes(), &created); err != nil {
		t.Fatalf("unmarshal created: %v", err)
	}
	if created.ID != "openai/my-custom-ft-v1" || created.PricingVersion != 1 || created.PricingStatus != domain.PricingStatusCustom {
		t.Fatalf("unexpected created model: %+v", created)
	}

	// 4. Duplicate create (same ID) -> 409 model_already_exists
	reqDup := httptest.NewRequest(http.MethodPost, "/admin/v1/catalogue/models", strings.NewReader(createBody))
	reqDup.Header.Set("Authorization", "Bearer "+cfg.Auth.MasterAdminKey)
	recDup := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recDup, reqDup)
	if recDup.Code != http.StatusConflict {
		t.Fatalf("expected 409 Conflict, got %d %s", recDup.Code, recDup.Body.String())
	}

	// 4b. Duplicate (provider, model_name) with distinct ID -> 409 model_already_exists (never 500 SQLSTATE 23505)
	dupTupleBody := `{
		"id":"openai/alias-dup-custom-ft",
		"provider":"openai",
		"model_name":"my-custom-ft-v1",
		"pricing_status":"custom",
		"pricing_provenance_source":"internal-finops-sheet"
	}`
	reqDupTuple := httptest.NewRequest(http.MethodPost, "/admin/v1/catalogue/models", strings.NewReader(dupTupleBody))
	reqDupTuple.Header.Set("Authorization", "Bearer "+cfg.Auth.MasterAdminKey)
	recDupTuple := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recDupTuple, reqDupTuple)
	if recDupTuple.Code != http.StatusConflict || !strings.Contains(recDupTuple.Body.String(), "model_already_exists") {
		t.Fatalf("expected 409 model_already_exists on duplicate (provider, model_name), got %d %s", recDupTuple.Code, recDupTuple.Body.String())
	}

	// 5. PUT /admin/v1/catalogue/models/{id} with URL-encoded slash bumps pricing_version
	escapedID := url.PathEscape(created.ID)
	updateBody := `{"provider":"openai","model_name":"my-custom-ft-v1","input_cost_micros_per_1m":750000,"output_cost_micros_per_1m":2000000,"pricing_status":"custom","pricing_provenance_source":"internal-finops-v2"}`
	reqUpdate := httptest.NewRequest(http.MethodPut, "/admin/v1/catalogue/models/"+escapedID, strings.NewReader(updateBody))
	reqUpdate.Header.Set("Authorization", "Bearer "+cfg.Auth.MasterAdminKey)
	recUpdate := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recUpdate, reqUpdate)
	if recUpdate.Code != http.StatusOK {
		t.Fatalf("expected 200 OK on PUT, got %d %s", recUpdate.Code, recUpdate.Body.String())
	}
	var updated domain.GlobalModel
	_ = json.Unmarshal(recUpdate.Body.Bytes(), &updated)
	if updated.PricingVersion != 2 || updated.InputCostMicrosPer1M != 750000 {
		t.Fatalf("expected pricing_version=2 & rate=750000, got %+v", updated)
	}

	// 6. GET /admin/v1/catalogue/stale detects stale effective_date & excludes fresh
	_ = repo.UpsertGlobalModel(ctx, &domain.GlobalModel{
		ID:                      "openai/old-model",
		Provider:                domain.ProviderOpenAI,
		ModelName:               "old-model",
		PricingStatus:           domain.PricingStatusVerified,
		PricingProvenanceSource: "https://openai.com/api/pricing/",
		PricingEffectiveDate:    "2024-01-01",
		LifecycleStatus:         domain.ModelStatusActive,
		UpdatedAt:               time.Now().UTC(),
	})
	reqStale := httptest.NewRequest(http.MethodGet, "/admin/v1/catalogue/stale?days=30", nil)
	reqStale.Header.Set("Authorization", "Bearer "+cfg.Auth.MasterAdminKey)
	recStale := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recStale, reqStale)
	if recStale.Code != http.StatusOK || !strings.Contains(recStale.Body.String(), "openai/old-model") {
		t.Fatalf("expected stale list to include openai/old-model, got %d %s", recStale.Code, recStale.Body.String())
	}

	// 7. DELETE /admin/v1/catalogue/models/{id} soft-deprecates
	reqDel := httptest.NewRequest(http.MethodDelete, "/admin/v1/catalogue/models/"+escapedID, nil)
	reqDel.Header.Set("Authorization", "Bearer "+cfg.Auth.MasterAdminKey)
	recDel := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recDel, reqDel)
	if recDel.Code != http.StatusOK || !strings.Contains(recDel.Body.String(), `"status":"deprecated"`) {
		t.Fatalf("expected 200 deprecated, got %d %s", recDel.Code, recDel.Body.String())
	}
	stored, _ := repo.GetGlobalModel(ctx, created.ID)
	if stored == nil || stored.LifecycleStatus != domain.ModelStatusDeprecated || stored.SupportsInference {
		t.Fatalf("expected deprecated model in repo, got %+v", stored)
	}
}

func TestResponsesAndSpendSummary_ZeroUnpricedAndReasonBreakdown(t *testing.T) {
	ctx := context.Background()
	cfg := config.Default()
	cfg.Auth.MasterAdminKey = "sk-gw-master-spend-test"
	repo := storage.NewMemoryRepository()
	srv, err := New(cfg, repo, nil, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	srv.StartWorkers(ctx)

	stubAdp := &stubToolAdapter{}
	srv.reg.Register(stubAdp)

	_ = repo.CreateOrganization(ctx, &domain.Organization{ID: "org_spend_summary", Name: "Spend Summary Org", IsActive: true})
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
	_ = repo.CreateModelGroup(ctx, &domain.ModelGroup{
		ID:              "mg_spend_summary",
		OrgID:           "org_spend_summary",
		Alias:           "gpt-4o-mini",
		RoutingStrategy: domain.StrategyRoundRobin,
		IsActive:        true,
	})
	_ = repo.CreateDeployment(ctx, &domain.Deployment{
		ID:             "dep_spend_summary",
		ModelGroupID:   "mg_spend_summary",
		GlobalModelID:  "openai/gpt-4o-mini",
		DeploymentName: "gpt-4o-mini",
		Status:         domain.DeploymentStatusActive,
		GlobalModel:    gm,
	})
	rawVK := "sk-gw-spend-vk-1234567890"
	_ = repo.CreateVirtualKey(ctx, &domain.VirtualKey{
		ID:               "vk_spend_summary",
		OrgID:            "org_spend_summary",
		KeyHash:          auth.HashKey(rawVK),
		KeyPrefix:        "sk-gw-spend-",
		AllowedModels:    []string{"*"},
		AllowedEndpoints: []string{"*"},
		IsActive:         true,
		CreatedAt:        time.Now().UTC(),
	})

	// 1. Call POST /v1/responses -> spend event MUST carry PricingStatus=verified so unpriced_requests == 0!
	req := httptest.NewRequest(http.MethodPost, "/v1/responses", strings.NewReader(`{"model":"gpt-4o-mini","input":"Say hello"}`))
	req.Header.Set("Authorization", "Bearer "+rawVK)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /v1/responses failed: %d %s", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("X-Gateway-Pricing-Status"); got != string(domain.PricingStatusVerified) {
		t.Fatalf("expected X-Gateway-Pricing-Status=verified, got %q", got)
	}

	// Flush async spend worker before inspecting repository summary
	srv.Shutdown(ctx)

	sum, err := repo.GetSpendSummary(ctx, "org_spend_summary")
	if err != nil {
		t.Fatalf("GetSpendSummary: %v", err)
	}
	if sum.TotalRequests < 1 || sum.UnpricedRequests != 0 {
		t.Fatalf("expected TotalRequests>=1 and UnpricedRequests=0 after /v1/responses, got %+v", sum)
	}

	// 2. Verify UnpricedByReason breakdown when unpriced events exist
	_ = repo.RecordSpendBatch(ctx, []domain.SpendEvent{
		{ID: "sp_u1", RequestID: "r_u1", OrgID: "org_spend_summary", PricingStatus: domain.PricingStatusUnknown, Usage: domain.TokenUsage{TotalTokens: 10}, CreatedAt: time.Now().UTC()},
		{ID: "sp_u2", RequestID: "r_u2", OrgID: "org_spend_summary", PricingStatus: domain.PricingStatusUnrecorded, Usage: domain.TokenUsage{TotalTokens: 5}, CreatedAt: time.Now().UTC()},
	})
	sum2, err := repo.GetSpendSummary(ctx, "org_spend_summary")
	if err != nil {
		t.Fatalf("GetSpendSummary(2): %v", err)
	}
	if sum2.UnpricedRequests != 2 || sum2.UnpricedByReason["unverified_pricing"] != 1 || sum2.UnpricedByReason["no_catalog_match"] != 1 {
		t.Fatalf("unexpected UnpricedByReason breakdown: %+v", sum2)
	}
}
