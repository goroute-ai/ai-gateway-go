package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

func TestAdminStrictJSON_KillSwitchTypoAndAliasSafety(t *testing.T) {
	cfg := defaultTestConfig()
	cfg.Auth.MasterAdminKey = "sk-gw-master-strict-test-key"
	repo := storage.NewMemoryRepository()
	srv, err := New(cfg, repo, nil, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := srv.Bootstrap(t.Context()); err != nil {
		t.Fatalf("Bootstrap: %v", err)
	}
	defer srv.Shutdown(context.Background())

	ctx := context.Background()
	_ = repo.CreateA2AAgent(ctx, &domain.A2AAgent{
		ID:          "ag-strict-1",
		OrgID:       "org_default",
		Name:        "Strict Agent",
		Slug:        "strict-agent",
		EndpointURL: "https://agent.example.test",
	})

	// 1. Typo {"kiled": true} MUST be rejected with 400 unknown_field + suggestion "killed"!
	reqTypo := httptest.NewRequest(http.MethodPost, "/admin/v1/a2a/agents/ag-strict-1/kill-switch", strings.NewReader(`{"kiled":true}`))
	reqTypo.Header.Set("Authorization", "Bearer "+cfg.Auth.MasterAdminKey)
	recTypo := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recTypo, reqTypo)
	if recTypo.Code != http.StatusBadRequest || !strings.Contains(recTypo.Body.String(), "unknown_field") || !strings.Contains(recTypo.Body.String(), "killed") {
		t.Fatalf("expected 400 unknown_field suggesting killed, got %d %s", recTypo.Code, recTypo.Body.String())
	}

	// 2. Legacy/ergonomic alias {"is_killed": true} activates kill-switch instead of silent no-op!
	reqAlias := httptest.NewRequest(http.MethodPost, "/admin/v1/a2a/agents/ag-strict-1/kill-switch", strings.NewReader(`{"is_killed":true}`))
	reqAlias.Header.Set("Authorization", "Bearer "+cfg.Auth.MasterAdminKey)
	recAlias := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recAlias, reqAlias)
	if recAlias.Code != http.StatusOK {
		t.Fatalf("expected 200 for is_killed alias, got %d %s", recAlias.Code, recAlias.Body.String())
	}
	ag, _ := repo.GetA2AAgent(ctx, "ag-strict-1")
	if ag == nil || !ag.IsKilled {
		t.Fatalf("expected agent.IsKilled=true after is_killed alias, got %+v", ag)
	}

	// 3. Empty body on rotate-kek returns descriptive 400 (never raw EOF)
	reqKEKEmpty := httptest.NewRequest(http.MethodPost, "/admin/v1/security/rotate-kek", bytes.NewReader(nil))
	reqKEKEmpty.Header.Set("Authorization", "Bearer "+cfg.Auth.MasterAdminKey)
	recKEKEmpty := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recKEKEmpty, reqKEKEmpty)
	if recKEKEmpty.Code != http.StatusBadRequest || !strings.Contains(recKEKEmpty.Body.String(), "new_master_key") {
		t.Fatalf("expected descriptive 400 mentioning new_master_key, got %d %s", recKEKEmpty.Code, recKEKEmpty.Body.String())
	}

	// 4. Dry-run rotate-kek reports staging status without mutating KEK
	dryBody, _ := json.Marshal(map[string]any{"new_master_key": strings.Repeat("e5f60718", 8)})
	reqDry := httptest.NewRequest(http.MethodPost, "/admin/v1/security/rotate-kek?dry_run=true", bytes.NewReader(dryBody))
	reqDry.Header.Set("Authorization", "Bearer "+cfg.Auth.MasterAdminKey)
	recDry := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recDry, reqDry)
	if recDry.Code != http.StatusOK || !strings.Contains(recDry.Body.String(), `"dry_run":true`) || !strings.Contains(recDry.Body.String(), `"all_staged":true`) {
		t.Fatalf("expected dry_run staging report, got %d %s", recDry.Code, recDry.Body.String())
	}

	// 5. Safety-critical PUT /admin/v1/budget-windows rejects unknown fields with 400
	reqBW := httptest.NewRequest(http.MethodPut, "/admin/v1/budget-windows", strings.NewReader(`{"org_id":"org_default","scope_type":"org","scope_id":"org_default","window_type":"rolling_24h","max_budget_micros":100,"max_budgt_micros":50}`))
	reqBW.Header.Set("Authorization", "Bearer "+cfg.Auth.MasterAdminKey)
	recBW := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recBW, reqBW)
	if recBW.Code != http.StatusBadRequest || !strings.Contains(recBW.Body.String(), "unknown_field") {
		t.Fatalf("expected 400 unknown_field on budget-windows typo, got %d %s", recBW.Code, recBW.Body.String())
	}

	// 6. Non-critical route in default "warn" mode succeeds while emitting X-Gateway-Warning header
	reqWarn := httptest.NewRequest(http.MethodPost, "/admin/v1/organizations", strings.NewReader(`{"name":"Warn Org","slug":"warn-org-1","bogus_extra_field":true}`))
	reqWarn.Header.Set("Authorization", "Bearer "+cfg.Auth.MasterAdminKey)
	recWarn := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recWarn, reqWarn)
	if recWarn.Code != http.StatusCreated {
		t.Fatalf("expected 201 in warn mode, got %d %s", recWarn.Code, recWarn.Body.String())
	}
	if warnHdr := recWarn.Header().Get("X-Gateway-Warning"); !strings.Contains(warnHdr, "unknown_field:bogus_extra_field") {
		t.Fatalf("expected X-Gateway-Warning for unknown field in warn mode, got %q", warnHdr)
	}

	// 6b. Embedded-struct fields (like POST /admin/v1/keys) MUST NOT trigger false-positive warnings
	reqKeyOK := httptest.NewRequest(http.MethodPost, "/admin/v1/keys", strings.NewReader(`{"org_id":"org_default","name":"clean-embedded-key"}`))
	reqKeyOK.Header.Set("Authorization", "Bearer "+cfg.Auth.MasterAdminKey)
	recKeyOK := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recKeyOK, reqKeyOK)
	if recKeyOK.Code != http.StatusCreated {
		t.Fatalf("expected 201 for valid key payload, got %d %s", recKeyOK.Code, recKeyOK.Body.String())
	}
	if warnHdr := recKeyOK.Header().Get("X-Gateway-Warning"); warnHdr != "" {
		t.Fatalf("expected NO X-Gateway-Warning for valid embedded struct fields, got %q", warnHdr)
	}

	// 7. emptySliceIfNil serializes nil slices as [] instead of null
	var nilSlice []string
	encoded, _ := json.Marshal(emptySliceIfNil(nilSlice))
	if string(encoded) != "[]" {
		t.Fatalf("expected emptySliceIfNil to serialize as [], got %s", string(encoded))
	}
}

func TestFallbackTarget_AcceptsStringOrObject(t *testing.T) {
	var targets []domain.FallbackTarget
	if err := json.Unmarshal([]byte(`["gemini-2.5-flash",{"target":"gpt-4o-mini","overrides":{"temperature":0.2}}]`), &targets); err != nil {
		t.Fatalf("unmarshal mixed FallbackTarget list: %v", err)
	}
	if len(targets) != 2 || targets[0].GroupAliasOrID != "gemini-2.5-flash" || targets[1].GroupAliasOrID != "gpt-4o-mini" {
		t.Fatalf("unexpected parsed targets: %+v", targets)
	}
}
