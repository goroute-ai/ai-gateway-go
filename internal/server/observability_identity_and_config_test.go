package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/logger"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

func TestAuthenticatedRoutesEmitUserIDAndTenantIdentityInLogs(t *testing.T) {
	origLogger := logger.L()
	t.Cleanup(func() { logger.SetGlobal(origLogger) })

	var logBuf bytes.Buffer
	logger.Init(logger.Config{
		Level:  "info",
		Format: "json",
		Output: &logBuf,
	})

	cfg := config.Default()
	cfg.Auth.MasterAdminKey = "sk-gw-obs-routes-master-admin-key-2026"
	cfg.Security.Network.InboundCaller.ExposeOnPublicInternet = true
	cfg.MCP.Enabled = true
	repo := storage.NewMemoryRepository()

	srv, err := New(cfg, repo, nil, nil)
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	t.Cleanup(func() { _ = srv.Shutdown(context.Background()) })

	ctx := context.Background()
	org := &domain.Organization{ID: "org_obs_routes", Name: "Obs Routes Org", IsActive: true}
	if err := repo.CreateOrganization(ctx, org); err != nil {
		t.Fatalf("CreateOrganization: %v", err)
	}
	user := &domain.User{ID: "usr_obs_route_42", OrgID: org.ID, Email: "obs-route@example.com", Role: domain.RoleDeveloper, IsActive: true}
	if err := repo.CreateUser(ctx, user); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	// Issue a real virtual key bound to user so DataPlaneMiddleware populates IdentityContext.UserID.
	issueBody := `{"org_id":"org_obs_routes","user_id":"usr_obs_route_42","name":"obs-route-vk"}`
	issueReq := httptest.NewRequest(http.MethodPost, "/admin/v1/keys", strings.NewReader(issueBody))
	issueReq.Header.Set("Authorization", "Bearer "+cfg.Auth.MasterAdminKey)
	issueReq.Header.Set("Content-Type", "application/json")
	issueRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(issueRec, issueReq)
	if issueRec.Code != http.StatusCreated && issueRec.Code != http.StatusOK {
		t.Fatalf("issue virtual key failed: status=%d body=%s", issueRec.Code, issueRec.Body.String())
	}
	var issued struct {
		ID     string `json:"id"`
		RawKey string `json:"raw_key"`
	}
	if err := json.Unmarshal(issueRec.Body.Bytes(), &issued); err != nil || issued.RawKey == "" {
		t.Fatalf("decode issued key: err=%v body=%s", err, issueRec.Body.String())
	}

	cases := []struct {
		name         string
		path         string
		authHeader   string
		wantOrgID    string
		wantUserID   string
		wantVKID     string
		expectStatus int
	}{
		{
			name:         "auth_protected_me",
			path:         "/auth/me",
			authHeader:   "Bearer " + cfg.Auth.MasterAdminKey,
			wantUserID:   "master_admin",
			expectStatus: http.StatusOK,
		},
		{
			name:         "mcp_rest_tools_list",
			path:         "/mcp-rest/tools/list",
			authHeader:   "Bearer " + issued.RawKey,
			wantOrgID:    org.ID,
			wantUserID:   user.ID,
			wantVKID:     issued.ID,
			expectStatus: http.StatusOK,
		},
		{
			name:         "mcp_registry_feed",
			path:         "/v1/goroute/mcp/registry",
			authHeader:   "Bearer " + issued.RawKey,
			wantOrgID:    org.ID,
			wantUserID:   user.ID,
			wantVKID:     issued.ID,
			expectStatus: http.StatusOK,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			logBuf.Reset()
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			req.RemoteAddr = "198.51.100.44:51234"
			req.Header.Set("Authorization", tc.authHeader)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != tc.expectStatus {
				t.Fatalf("GET %s status = %d, want %d (body=%s)", tc.path, rec.Code, tc.expectStatus, rec.Body.String())
			}

			accessLog := findCompletedAccessLog(logBuf.String())
			if accessLog == nil {
				t.Fatalf("missing http access log for %s; raw=%s", tc.path, logBuf.String())
			}
			assertAccessLogIdentity(t, tc.path, accessLog, tc.wantOrgID, tc.wantUserID, tc.wantVKID, "198.51.100.44")
		})
	}
}

func findCompletedAccessLog(raw string) map[string]any {
	var accessLog map[string]any
	for line := range strings.SplitSeq(strings.TrimSpace(raw), "\n") {
		if line == "" {
			continue
		}
		var entry map[string]any
		if err := json.Unmarshal([]byte(line), &entry); err == nil && entry["msg"] == "http request completed" {
			accessLog = entry
		}
	}
	return accessLog
}

func assertAccessLogIdentity(t *testing.T, path string, accessLog map[string]any, wantOrg, wantUser, wantVK, wantIP string) {
	t.Helper()
	if wantOrg != "" && accessLog["org_id"] != wantOrg {
		t.Fatalf("path %s: org_id = %v, want %q", path, accessLog["org_id"], wantOrg)
	}
	if wantUser != "" && accessLog["user_id"] != wantUser {
		t.Fatalf("path %s: user_id = %v, want %q (entry=%+v)", path, accessLog["user_id"], wantUser, accessLog)
	}
	if wantVK != "" && accessLog["virtual_key_id"] != wantVK {
		t.Fatalf("path %s: virtual_key_id = %v, want %q", path, accessLog["virtual_key_id"], wantVK)
	}
	if accessLog["remote_ip"] != wantIP {
		t.Fatalf("path %s: expected port-stripped remote_ip %q, got %v", path, wantIP, accessLog["remote_ip"])
	}
}

func TestAdminConfigRedactsPerSignalOTelHeadersAndSurfacesExportHealth(t *testing.T) {
	failCollector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer failCollector.Close()

	cfg := config.Default()
	cfg.Auth.MasterAdminKey = "sk-gw-obs-cfg-master-admin-key-2026"
	cfg.Security.Network.OutboundSSRF.AllowPrivateNetworks = true
	cfg.Security.Network.OutboundSSRF.AllowInsecureHTTP = true
	cfg.Security.Network.OutboundSSRF.AllowedSchemes = []string{"http", "https"}

	sampleRatio := 0.5
	cfg.OTel.Enabled = true
	cfg.OTel.Endpoint = failCollector.URL
	cfg.OTel.Protocol = "http/protobuf"
	cfg.OTel.Timeout = 2 * time.Second
	cfg.OTel.Compression = "gzip"
	cfg.OTel.Headers = map[string]string{"Authorization": "Bearer base-otel-secret-canary"}
	cfg.OTel.Traces.Headers = map[string]string{"X-Trace-Token": "trace-secret-canary-111"}
	cfg.OTel.Metrics.Headers = map[string]string{"X-Metric-Token": "metric-secret-canary-222"}
	cfg.OTel.Metrics.ExportInterval = 150 * time.Millisecond
	cfg.OTel.Logs.Headers = map[string]string{"X-Log-Token": "log-secret-canary-333"}
	cfg.OTel.Logs.MinLevel = "warn"
	cfg.OTel.Logs.SampleRatio = &sampleRatio

	repo := storage.NewMemoryRepository()
	srv, err := New(cfg, repo, nil, nil)
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	t.Cleanup(func() { _ = srv.Shutdown(context.Background()) })

	// 1. Verify /admin/v1/config redacts ALL per-signal headers and exposes new OTel settings.
	cfgReq := httptest.NewRequest(http.MethodGet, "/admin/v1/config", nil)
	cfgReq.Header.Set("Authorization", "Bearer "+cfg.Auth.MasterAdminKey)
	cfgRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(cfgRec, cfgReq)
	if cfgRec.Code != http.StatusOK {
		t.Fatalf("GET /admin/v1/config status=%d body=%s", cfgRec.Code, cfgRec.Body.String())
	}
	bodyText := cfgRec.Body.String()
	for _, secret := range []string{
		"base-otel-secret-canary",
		"trace-secret-canary-111",
		"metric-secret-canary-222",
		"log-secret-canary-333",
	} {
		if strings.Contains(bodyText, secret) {
			t.Fatalf("/admin/v1/config leaked OTel header secret %q!", secret)
		}
	}
	for _, expected := range []string{`"timeout":"2s"`, `"compression":"gzip"`, `"min_level":"warn"`, `"sample_ratio":0.5`} {
		if !strings.Contains(bodyText, expected) {
			t.Fatalf("/admin/v1/config missing expected OTel field %s in %s", expected, bodyText)
		}
	}

	// 2. Wait for one periodic metric export against the failing 400 collector and verify
	// /admin/v1/observability/metrics surfaces otel_export_errors + sanitized last error.
	deadline := time.Now().Add(3 * time.Second)
	var lastSnap struct {
		OTelEnabled        bool           `json:"otel_enabled"`
		OTelSignals        []string       `json:"otel_signals"`
		OTelExportErrors   int64          `json:"otel_export_errors"`
		OTelExportLastErr  string         `json:"otel_export_last_error"`
		OTelExportBySignal map[string]any `json:"otel_export_by_signal"`
	}
	for time.Now().Before(deadline) {
		mReq := httptest.NewRequest(http.MethodGet, "/admin/v1/observability/metrics", nil)
		mReq.Header.Set("Authorization", "Bearer "+cfg.Auth.MasterAdminKey)
		mRec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(mRec, mReq)
		if mRec.Code == http.StatusOK && json.Unmarshal(mRec.Body.Bytes(), &lastSnap) == nil && lastSnap.OTelExportErrors > 0 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !lastSnap.OTelEnabled || len(lastSnap.OTelSignals) != 3 {
		t.Fatalf("expected all 3 OTLP signals active, got %+v", lastSnap)
	}
	if lastSnap.OTelExportErrors == 0 || lastSnap.OTelExportLastErr == "" || len(lastSnap.OTelExportBySignal) == 0 {
		t.Fatalf("expected OTLP export errors surfaced on /admin/v1/observability/metrics, got %+v", lastSnap)
	}
	if strings.Contains(lastSnap.OTelExportLastErr, "secret-canary") {
		t.Fatalf("otel_export_last_error leaked secret: %q", lastSnap.OTelExportLastErr)
	}
}
