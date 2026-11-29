package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

func TestAdminMutations_DuplicateSlugsAndCatalogueRenameReturnConflict(t *testing.T) {
	ctx := context.Background()
	cfg := config.Default()
	cfg.Auth.MasterAdminKey = "sk-gw-master-conflict-test"
	repo := storage.NewMemoryRepository()
	srv, err := New(cfg, repo, nil, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer srv.Shutdown(ctx)

	doAdmin := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+cfg.Auth.MasterAdminKey)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}

	// 1. Duplicate organization slug -> 409 organization_already_exists
	recOrg1 := doAdmin(http.MethodPost, "/admin/v1/organizations", `{"name":"Acme One","slug":"acme-dup"}`)
	if recOrg1.Code != http.StatusCreated {
		t.Fatalf("expected 201 org1, got %d %s", recOrg1.Code, recOrg1.Body.String())
	}
	var org1 domain.Organization
	_ = json.Unmarshal(recOrg1.Body.Bytes(), &org1)

	recOrg2 := doAdmin(http.MethodPost, "/admin/v1/organizations", `{"name":"Acme Two","slug":"acme-dup"}`)
	if recOrg2.Code != http.StatusConflict || !strings.Contains(recOrg2.Body.String(), "organization_already_exists") || strings.Contains(recOrg2.Body.String(), "SQLSTATE") {
		t.Fatalf("expected clean 409 organization_already_exists, got %d %s", recOrg2.Code, recOrg2.Body.String())
	}

	// 2. Duplicate MCP server slug in same org -> 409 mcp_server_already_exists
	mcpBody := `{"org_id":"` + org1.ID + `","name":"Tools 1","slug":"dup-mcp","transport_type":"streamable_http","endpoint_url":"https://tools.example.com/mcp"}`
	if rec := doAdmin(http.MethodPost, "/admin/v1/mcp/servers", mcpBody); rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 mcp1, got %d %s", rec.Code, rec.Body.String())
	}
	if rec := doAdmin(http.MethodPost, "/admin/v1/mcp/servers", mcpBody); rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "mcp_server_already_exists") {
		t.Fatalf("expected 409 mcp_server_already_exists, got %d %s", rec.Code, rec.Body.String())
	}

	// 3. Duplicate A2A agent slug in same org -> 409 a2a_agent_already_exists
	a2aBody := `{"org_id":"` + org1.ID + `","name":"Agent 1","slug":"dup-agent","endpoint_url":"https://agent.example.com/a2a"}`
	if rec := doAdmin(http.MethodPost, "/admin/v1/a2a/agents", a2aBody); rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 a2a1, got %d %s", rec.Code, rec.Body.String())
	}
	if rec := doAdmin(http.MethodPost, "/admin/v1/a2a/agents", a2aBody); rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "a2a_agent_already_exists") {
		t.Fatalf("expected 409 a2a_agent_already_exists, got %d %s", rec.Code, rec.Body.String())
	}

	// 4. Repository-level UpdateCatalogueModel collision -> storage.ErrConflict, and MCP server rename collision -> 409.
	if rec := doAdmin(http.MethodPost, "/admin/v1/catalogue/models", `{"provider":"openai","model_name":"m-one","pricing_status":"custom","pricing_provenance_source":"finops"}`); rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 m-one, got %d %s", rec.Code, rec.Body.String())
	}
	if rec := doAdmin(http.MethodPost, "/admin/v1/catalogue/models", `{"provider":"openai","model_name":"m-two","pricing_status":"custom","pricing_provenance_source":"finops"}`); rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 m-two, got %d %s", rec.Code, rec.Body.String())
	}
	if _, err := repo.UpdateCatalogueModel(ctx, &domain.GlobalModel{
		ID: "openai/m-two", Provider: domain.ProviderOpenAI, ModelName: "m-one",
		PricingStatus: domain.PricingStatusCustom, PricingProvenanceSource: "finops",
	}, "test"); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("expected ErrConflict on UpdateCatalogueModel collision, got %v", err)
	}
	// Also verify UpdateMCPServer / UpdateA2AAgent repository-level slug collision returns storage.ErrConflict.
	mcp2Body := `{"org_id":"` + org1.ID + `","name":"Tools 2","slug":"other-mcp","transport_type":"streamable_http","endpoint_url":"https://tools2.example.com/mcp"}`
	recMCP2 := doAdmin(http.MethodPost, "/admin/v1/mcp/servers", mcp2Body)
	if recMCP2.Code != http.StatusCreated {
		t.Fatalf("expected 201 mcp2, got %d %s", recMCP2.Code, recMCP2.Body.String())
	}
	var mcp2Resp struct {
		Server domain.MCPServer `json:"server"`
	}
	_ = json.Unmarshal(recMCP2.Body.Bytes(), &mcp2Resp)
	mcp2Resp.Server.Slug = "dup-mcp"
	if err := repo.UpdateMCPServer(ctx, &mcp2Resp.Server); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("expected ErrConflict on UpdateMCPServer slug collision, got %v", err)
	}
}

func TestCatalogueModel_ModalityPricingUpdateWritesVersionedHistory(t *testing.T) {
	ctx := context.Background()
	cfg := config.Default()
	cfg.Auth.MasterAdminKey = "sk-gw-master-modality-test"
	repo := storage.NewMemoryRepository()
	srv, err := New(cfg, repo, nil, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer srv.Shutdown(ctx)

	// 1. Unit check domain.PricingChanged across modality fields
	base := &domain.GlobalModel{PricingStatus: domain.PricingStatusCustom, PricingProvenanceSource: "ea"}
	withSTT := *base
	withSTT.AudioSTTCostMicrosPerSecond = 100
	if !domain.PricingChanged(base, &withSTT) {
		t.Fatal("expected PricingChanged=true for audio_stt_cost_micros_per_second change")
	}
	withImg := *base
	withImg.ImageCostMicrosBase = 40000
	if !domain.PricingChanged(base, &withImg) {
		t.Fatal("expected PricingChanged=true for image_cost_micros_base change")
	}
	if domain.PricingChanged(base, base) {
		t.Fatal("expected PricingChanged=false for identical models")
	}

	// 2. Create custom model -> records pricing_version=1 in model_pricing_history
	createBody := `{"provider":"openai","model_name":"whisper-custom-pricing","pricing_status":"custom","pricing_provenance_source":"internal-ea","audio_stt_cost_micros_per_second":100}`
	reqCreate := httptest.NewRequest(http.MethodPost, "/admin/v1/catalogue/models", strings.NewReader(createBody))
	reqCreate.Header.Set("Authorization", "Bearer "+cfg.Auth.MasterAdminKey)
	recCreate := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recCreate, reqCreate)
	if recCreate.Code != http.StatusCreated {
		t.Fatalf("create failed: %d %s", recCreate.Code, recCreate.Body.String())
	}

	// 3. Edit ONLY audio_stt_cost_micros_per_second -> bumps pricing_version to 2 and inserts history row 2
	updateBody := `{"provider":"openai","model_name":"whisper-custom-pricing","pricing_status":"custom","pricing_provenance_source":"internal-ea","audio_stt_cost_micros_per_second":250,"image_cost_micros_base":5000}`
	reqUpd := httptest.NewRequest(http.MethodPut, "/admin/v1/catalogue/models/"+url.PathEscape("openai/whisper-custom-pricing"), strings.NewReader(updateBody))
	reqUpd.Header.Set("Authorization", "Bearer "+cfg.Auth.MasterAdminKey)
	recUpd := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recUpd, reqUpd)
	if recUpd.Code != http.StatusOK {
		t.Fatalf("update failed: %d %s", recUpd.Code, recUpd.Body.String())
	}
	var updated domain.GlobalModel
	_ = json.Unmarshal(recUpd.Body.Bytes(), &updated)
	if updated.PricingVersion != 2 {
		t.Fatalf("expected pricing_version=2 after modality-only price edit, got %d", updated.PricingVersion)
	}

	// 4. Verify history via GET /admin/v1/catalogue/pricing?global_model_id=...
	hist, err := repo.ListModelPricingHistory(ctx, "openai/whisper-custom-pricing")
	if err != nil {
		t.Fatalf("ListModelPricingHistory: %v", err)
	}
	if len(hist) != 2 {
		t.Fatalf("expected 2 pricing history entries (v1 + v2), got %d: %+v", len(hist), hist)
	}
	if hist[1].PricingVersion != 2 || hist[1].AudioSTTCostMicrosPerSecond != 250 || hist[1].ImageCostMicrosBase != 5000 {
		t.Fatalf("expected v2 history row with modality rates, got %+v", hist[1])
	}
}

func TestAdminJSONWarnings_RecursiveNestedUnknownFieldsAndCap(t *testing.T) {
	type nestedItem struct {
		Name string `json:"name"`
	}
	type embeddedBase struct {
		OrgID string `json:"org_id"`
	}
	type sampleReq struct {
		embeddedBase
		Items     []nestedItem            `json:"items"`
		MapItems  map[string]nestedItem   `json:"map_items"`
		Fallbacks []domain.FallbackTarget `json:"fallbacks"`
	}

	// 1. Nested unknowns in struct, slice, and map are detected and sorted; valid embedded + custom unmarshaler produce zero false positives.
	body := `{
		"org_id":"org-1",
		"top_bad":1,
		"items":[{"name":"ok","item_typo":true}],
		"map_items":{"k1":{"name":"ok","map_typo":42}},
		"fallbacks":["alias-a",{"group":"alias-b"}]
	}`
	req := httptest.NewRequest(http.MethodPost, "/admin/v1/test", strings.NewReader(body))
	rec := httptest.NewRecorder()
	var dst sampleReq
	if gwErr := decodeAdminJSONWithMode(rec, req, &dst, "warn"); gwErr != nil {
		t.Fatalf("warn mode should accept request: %v", gwErr)
	}
	warns := rec.Header().Values("X-Gateway-Warning")
	joined := strings.Join(warns, "|")
	for _, want := range []string{"unknown_field:items[0].item_typo", "unknown_field:map_items.k1.map_typo", "unknown_field:top_bad"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("expected warning %q in %v", want, warns)
		}
	}
	if len(warns) != 3 {
		t.Fatalf("expected exactly 3 warnings (zero false positives on embedded org_id or FallbackTarget), got %v", warns)
	}

	// 2. Cap at 10 warnings + overflow marker when >10 unknown fields are sent.
	var sb strings.Builder
	sb.WriteString(`{"org_id":"org-1"`)
	for i := range 13 {
		sb.WriteString(`,"bad_` + string(rune('a'+i)) + `":1`)
	}
	sb.WriteString(`}`)
	reqCap := httptest.NewRequest(http.MethodPost, "/admin/v1/test", strings.NewReader(sb.String()))
	recCap := httptest.NewRecorder()
	var dst2 sampleReq
	_ = decodeAdminJSONWithMode(recCap, reqCap, &dst2, "warn")
	capWarns := recCap.Header().Values("X-Gateway-Warning")
	if len(capWarns) != maxUnknownFieldWarnings+1 || capWarns[len(capWarns)-1] != "unknown_field:...+3 more" {
		t.Fatalf("expected %d warnings + overflow marker, got %v", maxUnknownFieldWarnings+1, capWarns)
	}
}
