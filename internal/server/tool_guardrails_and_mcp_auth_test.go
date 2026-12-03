package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/alicebob/miniredis/v2"
	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

func doAdminTestJSON(t *testing.T, ts *httptest.Server, method, path, adminKey string, body any) (int, []byte) {
	t.Helper()
	var rdr io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, ts.URL+path, rdr)
	if err != nil {
		t.Fatalf("new request %s %s: %v", method, path, err)
	}
	req.Header.Set("Authorization", "Bearer "+adminKey)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do request %s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, raw
}

func TestAdminGuardrailsRejectsPromptInjectionRedactAction(t *testing.T) {
	ctx := context.Background()
	cfg := config.Default()
	redisSrv := miniredis.RunT(t)
	cfg.Auth.MasterAdminKey = "sk-gw-master-admin-gr-redact-test"
	repo := storage.NewMemoryRepository()
	rf := storage.NewRedisFabric(redisSrv.Addr(), "", 0)
	defer rf.Client().Close()

	gw, err := New(cfg, repo, rf, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	gw.StartWorkers(ctx)
	defer gw.Shutdown(ctx)

	ts := httptest.NewServer(gw.Handler())
	defer ts.Close()

	status, raw := doAdminTestJSON(t, ts, http.MethodPost, "/admin/v1/organizations/org_default/guardrails", cfg.Auth.MasterAdminKey, map[string]any{
		"enable_prompt_injection": true,
		"prompt_injection_action": "redact",
	})
	if status != http.StatusBadRequest {
		t.Fatalf("expected 400 rejecting prompt_injection_action=redact, got %d: %s", status, string(raw))
	}
	if !strings.Contains(string(raw), "invalid_guardrail_action") {
		t.Fatalf("expected invalid_guardrail_action code, got: %s", string(raw))
	}

	// Verify block and audit remain accepted.
	for _, act := range []string{"block", "audit"} {
		st, body := doAdminTestJSON(t, ts, http.MethodPost, "/admin/v1/organizations/org_default/guardrails", cfg.Auth.MasterAdminKey, map[string]any{
			"enable_prompt_injection": true,
			"prompt_injection_action": act,
		})
		if st != http.StatusOK {
			t.Fatalf("expected 200 for prompt_injection_action=%q, got %d: %s", act, st, string(body))
		}
	}
}

func TestAdminMCPServer_StaticAuthValidationOnCreateAndUpdate(t *testing.T) {
	ctx := context.Background()
	cfg := config.Default()
	redisSrv := miniredis.RunT(t)
	cfg.Auth.MasterAdminKey = "sk-gw-master-admin-mcp-static-test"
	cfg.Security.Network.OutboundSSRF.AllowPrivateNetworks = true
	cfg.Security.Network.OutboundSSRF.AllowInsecureHTTP = true
	repo := storage.NewMemoryRepository()
	rf := storage.NewRedisFabric(redisSrv.Addr(), "", 0)
	defer rf.Client().Close()

	gw, err := New(cfg, repo, rf, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	gw.StartWorkers(ctx)
	defer gw.Shutdown(ctx)

	ts := httptest.NewServer(gw.Handler())
	defer ts.Close()

	// 1. Reject create with auth_type="static" and neither auth_secret nor static auth header.
	st, raw := doAdminTestJSON(t, ts, http.MethodPost, "/admin/v1/mcp/servers", cfg.Auth.MasterAdminKey, map[string]any{
		"org_id":       "org_default",
		"name":         "Bad Static Server",
		"slug":         "bad-static",
		"endpoint_url": "http://127.0.0.1:9999/mcp",
		"auth_type":    "static",
	})
	if st != http.StatusBadRequest || !strings.Contains(string(raw), "missing_auth_secret") {
		t.Fatalf("expected 400 missing_auth_secret on empty static create, got %d: %s", st, string(raw))
	}

	// 2. Accept create with auth_type="static" and auth header in static_headers.
	st, raw = doAdminTestJSON(t, ts, http.MethodPost, "/admin/v1/mcp/servers", cfg.Auth.MasterAdminKey, map[string]any{
		"org_id":         "org_default",
		"name":           "Header Static Server",
		"slug":           "header-static",
		"endpoint_url":   "http://127.0.0.1:9999/mcp",
		"auth_type":      "static",
		"static_headers": map[string]string{"X-Auth-Token": "tok-123"},
	})
	if st != http.StatusCreated {
		t.Fatalf("expected 201 for static with X-Auth-Token header, got %d: %s", st, string(raw))
	}

	// 3. Create auth_type="none", then reject updating auth_type to "static" without credentials.
	st, raw = doAdminTestJSON(t, ts, http.MethodPost, "/admin/v1/mcp/servers", cfg.Auth.MasterAdminKey, map[string]any{
		"org_id":       "org_default",
		"name":         "Open Server",
		"slug":         "open-srv",
		"endpoint_url": "http://127.0.0.1:9999/mcp",
		"auth_type":    "none",
	})
	if st != http.StatusCreated {
		t.Fatalf("expected 201 for none server, got %d: %s", st, string(raw))
	}
	var created struct {
		Server domain.MCPServer `json:"server"`
	}
	_ = json.Unmarshal(raw, &created)

	st, raw = doAdminTestJSON(t, ts, http.MethodPut, "/admin/v1/mcp/servers/"+created.Server.ID, cfg.Auth.MasterAdminKey, map[string]any{
		"auth_type": "static",
	})
	if st != http.StatusBadRequest || !strings.Contains(string(raw), "missing_auth_secret") {
		t.Fatalf("expected 400 missing_auth_secret when switching none->static without credentials, got %d: %s", st, string(raw))
	}

	// 4. Succeed updating auth_type to "static" when supplying auth_secret.
	st, raw = doAdminTestJSON(t, ts, http.MethodPut, "/admin/v1/mcp/servers/"+created.Server.ID, cfg.Auth.MasterAdminKey, map[string]any{
		"auth_type":   "static",
		"auth_secret": "real-token-value",
	})
	if st != http.StatusOK {
		t.Fatalf("expected 200 when switching none->static with auth_secret, got %d: %s", st, string(raw))
	}
}
