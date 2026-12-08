package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/alicebob/miniredis/v2"
	"github.com/goroute-ai/ai-gateway-go/internal/auth"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/mcp"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

func TestGlobalHostAllowlistMiddlewareAndCLILoginOriginFailClosed(t *testing.T) {
	t.Run("enforces allowed_hosts globally while exempting health probes", func(t *testing.T) {
		cfg := defaultTestConfig()
		cfg.Server.Environment = "production"
		cfg.Server.AllowedHosts = []string{"gw.corp.example", "alt.corp.example:8443"}

		gw, err := New(cfg, storage.NewMemoryRepository(), nil, nil)
		if err != nil {
			t.Fatalf("New: %v", err)
		}

		// Disallowed Host is rejected on API routes.
		reqBad := httptest.NewRequest(http.MethodGet, "https://evil.example/v1/models", nil)
		reqBad.Host = "evil.example"
		recBad := httptest.NewRecorder()
		gw.Handler().ServeHTTP(recBad, reqBad)
		if recBad.Code != http.StatusForbidden {
			t.Fatalf("disallowed Host status = %d, want 403; body=%s", recBad.Code, recBad.Body.String())
		}

		// Health probes remain reachable via pod IP even when allowed_hosts is set.
		for _, path := range []string{"/healthz", "/readyz"} {
			reqProbe := httptest.NewRequest(http.MethodGet, "http://10.244.0.9:8080"+path, nil)
			reqProbe.Host = "10.244.0.9:8080"
			recProbe := httptest.NewRecorder()
			gw.Handler().ServeHTTP(recProbe, reqProbe)
			if recProbe.Code != http.StatusOK {
				t.Fatalf("probe %s status = %d, want 200; body=%s", path, recProbe.Code, recProbe.Body.String())
			}
		}

		// Allowed Host passes through middleware.
		reqOK := httptest.NewRequest(http.MethodPost, "https://gw.corp.example/auth/cli/start", strings.NewReader(`{}`))
		reqOK.Host = "gw.corp.example"
		recOK := httptest.NewRecorder()
		gw.Handler().ServeHTTP(recOK, reqOK)
		if recOK.Code != http.StatusOK {
			t.Fatalf("allowed Host CLI start status = %d, want 200; body=%s", recOK.Code, recOK.Body.String())
		}
		if !strings.Contains(recOK.Body.String(), "https://gw.corp.example/ui/cli?login_id=") {
			t.Fatalf("expected canonical verification_url, got %s", recOK.Body.String())
		}
	})

	t.Run("CLI login fails closed in production when public_base_url and allowed_hosts are unset", func(t *testing.T) {
		cfg := defaultTestConfig()
		cfg.Server.Environment = "production"
		cfg.Server.PublicBaseURL = ""
		cfg.Server.AllowedHosts = nil

		gw, err := New(cfg, storage.NewMemoryRepository(), nil, nil)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		req := httptest.NewRequest(http.MethodPost, "https://spoofed.attacker.example/auth/cli/start", strings.NewReader(`{}`))
		req.Host = "spoofed.attacker.example"
		rec := httptest.NewRecorder()
		gw.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("CLI start without canonical origin in production = %d, want 503; body=%s", rec.Code, rec.Body.String())
		}
		if strings.Contains(rec.Body.String(), "spoofed.attacker.example") {
			t.Fatalf("response must never echo spoofed Host header: %s", rec.Body.String())
		}
	})
}

type failingListFilesRepo struct {
	storage.Repository
	err error
}

func (r failingListFilesRepo) ListFiles(context.Context, string, string) ([]*domain.CanonicalFile, error) {
	return nil, r.err
}

func TestFileListHidesRawDBErrorAndOmitsStoragePath(t *testing.T) {
	cfg := defaultTestConfig()
	cfg.Server.Environment = "test"
	baseRepo := storage.NewMemoryRepository()
	ctx := context.Background()
	if err := baseRepo.CreateOrganization(ctx, &domain.Organization{ID: "org_files", Name: "Files Org", Slug: "files-org", IsActive: true}); err != nil {
		t.Fatalf("CreateOrganization: %v", err)
	}
	if err := baseRepo.CreateFile(ctx, &domain.CanonicalFile{
		ID:          "file-secret-path-1",
		OrgID:       "org_files",
		Filename:    "batch.jsonl",
		Purpose:     "batch",
		Status:      "uploaded",
		StoragePath: "/var/lib/goroute/internal-secret-disk/file-secret-path-1",
	}); err != nil {
		t.Fatalf("CreateFile: %v", err)
	}

	gw, err := New(cfg, baseRepo, nil, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ts := httptest.NewServer(gw.Handler())
	defer ts.Close()
	keyStatus, keyRaw := doAdminTestJSON(t, ts, http.MethodPost, "/admin/v1/keys", cfg.Auth.MasterAdminKey, map[string]any{
		"org_id": "org_files",
		"name":   "files-key",
	})
	if keyStatus != http.StatusCreated {
		t.Fatalf("create virtual key status=%d body=%s", keyStatus, string(keyRaw))
	}
	var issued struct {
		RawKey string `json:"raw_key"`
	}
	if err := json.Unmarshal(keyRaw, &issued); err != nil || issued.RawKey == "" {
		t.Fatalf("unmarshal virtual key: %v body=%s", err, string(keyRaw))
	}

	// GET /v1/files and GET /v1/files/{id} must never expose storage_path.
	for _, path := range []string{"/v1/files", "/v1/files/file-secret-path-1"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Authorization", "Bearer "+issued.RawKey)
		rec := httptest.NewRecorder()
		gw.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s status = %d, want 200; body=%s", path, rec.Code, rec.Body.String())
		}
		if strings.Contains(rec.Body.String(), "storage_path") || strings.Contains(rec.Body.String(), "internal-secret-disk") {
			t.Fatalf("GET %s leaked internal storage_path: %s", path, rec.Body.String())
		}
	}

	// Raw storage failure must return generic client error, never internal SQL details.
	rawErr := errors.New(`ERROR: relation "files" column "storage_path" secret_dsn_detail`)
	gwFail, err := New(cfg, failingListFilesRepo{Repository: baseRepo, err: rawErr}, nil, nil)
	if err != nil {
		t.Fatalf("New failing repo: %v", err)
	}
	reqFail := httptest.NewRequest(http.MethodGet, "/v1/files", nil)
	reqFail.Header.Set("Authorization", "Bearer "+issued.RawKey)
	recFail := httptest.NewRecorder()
	gwFail.Handler().ServeHTTP(recFail, reqFail)
	if recFail.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 on DB failure, got %d", recFail.Code)
	}
	if strings.Contains(recFail.Body.String(), "secret_dsn_detail") || strings.Contains(recFail.Body.String(), "relation") {
		t.Fatalf("500 response leaked raw DB error: %s", recFail.Body.String())
	}
}

func TestAdminMCPServerStaticHeadersEncryptedAtRestAndRewrappedOnKEKRotation(t *testing.T) {
	ctx := context.Background()
	oldKey := strings.Repeat("7a", 32)
	newKey := strings.Repeat("8b", 32)

	cfg := defaultTestConfig()
	cfg.Server.Environment = "test"
	cfg.Auth.MasterEncryptionKey = oldKey
	mr := miniredis.RunT(t)
	rf := storage.NewRedisFabric(mr.Addr(), "", 0)
	defer rf.Close()

	repo := storage.NewMemoryRepository()
	if err := repo.CreateOrganization(ctx, &domain.Organization{ID: "org_default", Name: "Default", Slug: "default", IsActive: true}); err != nil {
		t.Fatalf("CreateOrganization: %v", err)
	}
	gw, err := New(cfg, repo, rf, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = gw.Shutdown(context.Background()) }()
	ts := httptest.NewServer(gw.Handler())
	defer ts.Close()

	status, raw := doAdminTestJSON(t, ts, http.MethodPost, "/admin/v1/mcp/servers", cfg.Auth.MasterAdminKey, map[string]any{
		"org_id":           "org_default",
		"name":             "Encrypted Headers MCP",
		"slug":             "enc-hdr-mcp",
		"protocol_version": "2026-07-28",
		"transport_type":   "streamable_http",
		"endpoint_url":     "https://mcp.example.com/rpc",
		"auth_type":        "static",
		"static_headers": map[string]string{
			"X-Auth-Token": "super-secret-static-mcp-header-value",
		},
	})
	if status != http.StatusCreated {
		t.Fatalf("create MCP server status=%d want 201; body=%s", status, string(raw))
	}
	if strings.Contains(string(raw), "super-secret-static-mcp-header-value") {
		t.Fatalf("API response leaked static header secret: %s", string(raw))
	}

	var createResp struct {
		Server struct {
			ID string `json:"id"`
		} `json:"server"`
	}
	if err := json.Unmarshal(raw, &createResp); err != nil {
		t.Fatalf("unmarshal create response: %v", err)
	}

	stored, err := repo.GetMCPServer(ctx, createResp.Server.ID)
	if err != nil {
		t.Fatalf("GetMCPServer: %v", err)
	}
	storedVal := stored.StaticHeaders["X-Auth-Token"]
	if !strings.HasPrefix(storedVal, "vault:") {
		t.Fatalf("expected stored static_headers[X-Auth-Token] to be encrypted with vault: envelope, got %q", storedVal)
	}
	if strings.Contains(storedVal, "super-secret-static-mcp-header-value") {
		t.Fatal("stored static_headers value must not contain plaintext secret")
	}

	// Rotate KEK and confirm static header ciphertext is re-wrapped under new KEK only.
	rotStatus, rotRaw := doAdminTestJSON(t, ts, http.MethodPost, "/admin/v1/security/rotate-kek", cfg.Auth.MasterAdminKey, map[string]any{
		"new_master_key": newKey,
	})
	if rotStatus != http.StatusOK {
		t.Fatalf("rotate-kek status=%d want 200; body=%s", rotStatus, string(rotRaw))
	}

	rotated, err := repo.GetMCPServer(ctx, createResp.Server.ID)
	if err != nil {
		t.Fatalf("GetMCPServer after rotate: %v", err)
	}
	if rotated.StaticHeaders["X-Auth-Token"] == storedVal {
		t.Fatal("expected static_headers ciphertext to change after KEK rotation")
	}
	newVault, err := auth.NewVault(newKey)
	if err != nil {
		t.Fatalf("NewVault(newKey): %v", err)
	}
	decrypted, err := mcp.DecryptStaticHeaders(newVault, rotated.OrgID, rotated.ID, rotated.StaticHeaders)
	if err != nil {
		t.Fatalf("DecryptStaticHeaders under new KEK: %v", err)
	}
	if decrypted["X-Auth-Token"] != "super-secret-static-mcp-header-value" {
		t.Fatalf("decrypted X-Auth-Token = %q, want super-secret-static-mcp-header-value", decrypted["X-Auth-Token"])
	}
}

func TestAdminMCPSyncDecryptsStaticHeadersInBothPaths(t *testing.T) {
	var seenTokens []string
	upstreamSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenTokens = append(seenTokens, r.Header.Get("X-Auth-Token"))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":"sync_1","result":{"tools":[{"name":"ping","description":"ping tool","inputSchema":{"type":"object"}}]}}`))
	}))
	defer upstreamSrv.Close()

	cfg := defaultTestConfig()
	cfg.Security.Network.OutboundSSRF.AllowPrivateNetworks = true
	cfg.Security.Network.OutboundSSRF.AllowInsecureHTTP = true
	repo := storage.NewMemoryRepository()
	gw, err := New(cfg, repo, nil, nil)
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	t.Cleanup(func() { _ = gw.Shutdown(context.Background()) })
	ts := httptest.NewServer(gw.Handler())
	defer ts.Close()

	status, raw := doAdminTestJSON(t, ts, http.MethodPost, "/admin/v1/mcp/servers", cfg.Auth.MasterAdminKey, map[string]any{
		"org_id":       "org_default",
		"name":         "Sync Encrypted Headers MCP",
		"slug":         "sync-enc-mcp",
		"endpoint_url": upstreamSrv.URL,
		"auth_type":    "static",
		"static_headers": map[string]string{
			"X-Auth-Token": "plaintext-sync-header-secret",
		},
	})
	if status != http.StatusCreated {
		t.Fatalf("create mcp server status=%d body=%s", status, string(raw))
	}
	var createResp struct {
		Server struct {
			ID string `json:"id"`
		} `json:"server"`
	}
	if err := json.Unmarshal(raw, &createResp); err != nil {
		t.Fatalf("unmarshal create resp: %v", err)
	}

	// 1. Primary path (s.mcpHub.Dispatcher() != nil)
	syncStatus, syncRaw := doAdminTestJSON(t, ts, http.MethodPost, "/admin/v1/mcp/servers/"+createResp.Server.ID+"/sync", cfg.Auth.MasterAdminKey, nil)
	if syncStatus != http.StatusOK {
		t.Fatalf("primary sync status=%d body=%s", syncStatus, string(syncRaw))
	}

	// 2. Fallback HTTP path (s.mcpHub == nil)
	savedHub := gw.mcpHub
	gw.mcpHub = nil
	defer func() { gw.mcpHub = savedHub }()
	fallbackStatus, fallbackRaw := doAdminTestJSON(t, ts, http.MethodPost, "/admin/v1/mcp/servers/"+createResp.Server.ID+"/sync", cfg.Auth.MasterAdminKey, nil)
	if fallbackStatus != http.StatusOK {
		t.Fatalf("fallback sync status=%d body=%s", fallbackStatus, string(fallbackRaw))
	}

	if len(seenTokens) != 2 {
		t.Fatalf("expected 2 upstream sync requests, got %d (%v)", len(seenTokens), seenTokens)
	}
	for i, tok := range seenTokens {
		if tok != "plaintext-sync-header-secret" {
			t.Fatalf("sync request %d received X-Auth-Token=%q, want plaintext-sync-header-secret (must not send raw vault: envelope)", i+1, tok)
		}
	}
}

type errGuardrailAndSCIMRepo struct {
	*storage.MemoryRepository
	sentinel string
}

func (r *errGuardrailAndSCIMRepo) GetGuardrailDefinition(_ context.Context, _ string) (*domain.GuardrailDefinition, error) {
	return nil, errors.New(r.sentinel)
}

func (r *errGuardrailAndSCIMRepo) ListUsers(_ context.Context, _ string) ([]*domain.User, error) {
	return nil, errors.New(r.sentinel)
}

func TestSCIMAndGuardrailHTTP500ErrorsScrubbed(t *testing.T) {
	cfg := defaultTestConfig()
	baseRepo := storage.NewMemoryRepository()
	gw, err := New(cfg, baseRepo, nil, nil)
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	t.Cleanup(func() { _ = gw.Shutdown(context.Background()) })
	if err := gw.Bootstrap(t.Context()); err != nil {
		t.Fatalf("server.Bootstrap: %v", err)
	}

	// Inject failing repo after bootstrap so startup completes normally.
	const leakedDetail = "pgx internal secret dsn://leak-detail-xyz"
	gw.repo = &errGuardrailAndSCIMRepo{MemoryRepository: baseRepo, sentinel: leakedDetail}
	gw.caps = storage.ResolveCapabilities(gw.repo)

	ts := httptest.NewServer(gw.Handler())
	defer ts.Close()

	// Guardrail GET 500 must not leak raw storage error.
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/admin/v1/guardrail-definitions/gr_missing", nil)
	req.Header.Set("Authorization", "Bearer "+cfg.Auth.MasterAdminKey)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("guardrail get: %v", err)
	}
	bodyBytes, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("guardrail status=%d want 500; body=%s", resp.StatusCode, string(bodyBytes))
	}
	if strings.Contains(string(bodyBytes), leakedDetail) {
		t.Fatalf("guardrail 500 response leaked internal error: %s", string(bodyBytes))
	}

	// SCIM Users GET 500 must not leak raw storage error.
	scimReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/scim/v2/Users", nil)
	scimReq.Header.Set("Authorization", "Bearer "+cfg.Auth.MasterAdminKey)
	scimReq.Header.Set("X-Gateway-Org-Id", "org_default")
	scimResp, err := http.DefaultClient.Do(scimReq)
	if err != nil {
		t.Fatalf("scim list users: %v", err)
	}
	scimBody, _ := io.ReadAll(scimResp.Body)
	_ = scimResp.Body.Close()
	if scimResp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("scim status=%d want 500; body=%s", scimResp.StatusCode, string(scimBody))
	}
	if strings.Contains(string(scimBody), leakedDetail) {
		t.Fatalf("scim 500 response leaked internal error: %s", string(scimBody))
	}
}
