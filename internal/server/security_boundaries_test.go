package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/goroute-ai/ai-gateway-go/internal/a2a"
	"github.com/goroute-ai/ai-gateway-go/internal/auth"
	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
)

func doServerJSON(t *testing.T, h http.Handler, method, path, bearer, remoteAddr string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		require.NoError(t, json.NewEncoder(&buf).Encode(body))
	}
	req := httptest.NewRequest(method, path, &buf)
	if remoteAddr != "" {
		req.RemoteAddr = remoteAddr
	} else {
		req.RemoteAddr = "127.0.0.1:41234"
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestRevokedKeyUnblockReactivationAndRotateRBAC(t *testing.T) {
	ctx := context.Background()
	repo := storage.NewMemoryRepository()
	cfg := defaultTestConfig()
	cfg.Auth.MasterAdminKey = "sk-gw-master-admin-test-rbac"
	cfg.Auth.MasterEncryptionKey = strings.Repeat("1e", 32)
	cfg.Security.Network.InboundCaller.ExposeOnPublicInternet = true

	gw, err := New(cfg, repo, nil, nil)
	require.NoError(t, err)

	require.NoError(t, repo.CreateOrganization(ctx, &domain.Organization{ID: "org_a", Name: "Org A", Slug: "org-a", IsActive: true}))
	require.NoError(t, repo.CreateTeam(ctx, &domain.Team{ID: "team_a", OrgID: "org_a", Name: "Team A", IsActive: true}))
	require.NoError(t, repo.CreateUser(ctx, &domain.User{ID: "usr_dev", OrgID: "org_a", TeamID: "team_a", Email: "dev@orga.example", Role: domain.RoleDeveloper, IsActive: true}))

	orgAdminKey, err := gw.authSvc.IssueVirtualKey(ctx, &domain.VirtualKey{
		OrgID:   "org_a",
		Name:    "org-admin",
		Role:    domain.RoleOrgAdmin,
		KeyType: domain.KeyTypeManagement,
	})
	require.NoError(t, err)

	teamAdminKey, err := gw.authSvc.IssueVirtualKey(ctx, &domain.VirtualKey{
		OrgID:   "org_a",
		TeamID:  "team_a",
		Name:    "team-admin",
		Role:    domain.RoleTeamAdmin,
		KeyType: domain.KeyTypeManagement,
	})
	require.NoError(t, err)

	targetKey, err := gw.authSvc.IssueVirtualKey(ctx, &domain.VirtualKey{
		OrgID:  "org_a",
		TeamID: "team_a",
		UserID: "usr_dev",
		Name:   "target-key",
	})
	require.NoError(t, err)

	// team_admin can block the key.
	recBlock := doServerJSON(t, gw.Handler(), http.MethodPost, "/admin/v1/keys/bulk-update", teamAdminKey.RawKey, "", map[string]any{
		"org_id":    "org_a",
		"key_ids":   []string{targetKey.ID},
		"is_active": false,
	})
	require.Equal(t, http.StatusOK, recBlock.Code, recBlock.Body.String())

	// Rotating a revoked key via admin endpoint returns 409 key_revoked.
	recRotate := doServerJSON(t, gw.Handler(), http.MethodPost, "/admin/v1/keys/"+targetKey.ID+"/rotate", orgAdminKey.RawKey, "", map[string]any{
		"grace_period_seconds": 60,
	})
	assert.Equal(t, http.StatusConflict, recRotate.Code, recRotate.Body.String())
	assert.Contains(t, recRotate.Body.String(), "key_revoked")

	// team_admin cannot unblock via /unblock, /bulk-update (is_active: true), or PUT /admin/v1/keys/{id} (is_active: true).
	recUnblock := doServerJSON(t, gw.Handler(), http.MethodPost, "/admin/v1/keys/"+targetKey.ID+"/unblock", teamAdminKey.RawKey, "", nil)
	assert.Equal(t, http.StatusForbidden, recUnblock.Code, recUnblock.Body.String())

	recBulkUnblock := doServerJSON(t, gw.Handler(), http.MethodPost, "/admin/v1/keys/bulk-update", teamAdminKey.RawKey, "", map[string]any{
		"org_id":    "org_a",
		"key_ids":   []string{targetKey.ID},
		"is_active": true,
	})
	assert.Equal(t, http.StatusForbidden, recBulkUnblock.Code, recBulkUnblock.Body.String())

	recPutReactivate := doServerJSON(t, gw.Handler(), http.MethodPut, "/admin/v1/keys/"+targetKey.ID, teamAdminKey.RawKey, "", map[string]any{
		"is_active": true,
	})
	assert.Equal(t, http.StatusForbidden, recPutReactivate.Code, recPutReactivate.Body.String())

	// org_admin CAN unblock the revoked key.
	recOrgUnblock := doServerJSON(t, gw.Handler(), http.MethodPost, "/admin/v1/keys/"+targetKey.ID+"/unblock", orgAdminKey.RawKey, "", nil)
	assert.Equal(t, http.StatusOK, recOrgUnblock.Code, recOrgUnblock.Body.String())
}

func TestTrustedProxyRightToLeftXFF_HTTPAndGRPC(t *testing.T) {
	t.Run("HTTP ignores spoofed leftmost XFF and forged real-ip headers by default", func(t *testing.T) {
		cfg := defaultTestConfig()
		cfg.Security.Network.InboundCaller.ExposeOnPublicInternet = false
		cfg.Security.Network.InboundCaller.TrustedProxyCIDRs = []string{"10.0.0.0/24"}

		gw, err := New(cfg, storage.NewMemoryRepository(), nil, nil)
		require.NoError(t, err)

		// Spoofed leftmost 127.0.0.1 with real public client IP on the right -> must see 203.0.113.9 and reject (403).
		req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
		req.RemoteAddr = "10.0.0.5:44321"
		req.Header.Set("X-Forwarded-For", "127.0.0.1, 203.0.113.9")
		rec := httptest.NewRecorder()
		gw.Handler().ServeHTTP(rec, req)
		assert.Equal(t, http.StatusForbidden, rec.Code)

		// Multi-hop trusted proxy chain skips rightmost trusted proxy hop and lands on public client IP -> 403.
		reqMulti := httptest.NewRequest(http.MethodGet, "/healthz", nil)
		reqMulti.RemoteAddr = "10.0.0.5:44321"
		reqMulti.Header.Add("X-Forwarded-For", "127.0.0.1")
		reqMulti.Header.Add("X-Forwarded-For", "203.0.113.9, 10.0.0.8")
		recMulti := httptest.NewRecorder()
		gw.Handler().ServeHTTP(recMulti, reqMulti)
		assert.Equal(t, http.StatusForbidden, recMulti.Code)

		// Forged True-Client-IP and X-Real-IP are ignored when trusted_real_ip_header is unset.
		reqForgedReal := httptest.NewRequest(http.MethodGet, "/healthz", nil)
		reqForgedReal.RemoteAddr = "10.0.0.5:44321"
		reqForgedReal.Header.Set("True-Client-IP", "127.0.0.1")
		reqForgedReal.Header.Set("X-Real-IP", "127.0.0.1")
		reqForgedReal.Header.Set("X-Forwarded-For", "203.0.113.9")
		recForgedReal := httptest.NewRecorder()
		gw.Handler().ServeHTTP(recForgedReal, reqForgedReal)
		assert.Equal(t, http.StatusForbidden, recForgedReal.Code)

		// Malformed rightmost XFF token stops walk instead of trusting leftmost 10.20.1.5.
		trustedNets := parseCIDRList([]string{"10.0.0.0/24"})
		got := resolveTrustedForwardedIP(nil, []string{"127.0.0.1, malformed-ip"}, trustedNets)
		assert.Nil(t, got)
	})

	t.Run("HTTP honors explicitly configured trusted_real_ip_header", func(t *testing.T) {
		cfg := defaultTestConfig()
		cfg.Server.TrustedRealIPHeader = "CF-Connecting-IP"
		cfg.Security.Network.InboundCaller.AllowedClientCIDRs = []string{"10.20.0.0/16"}
		cfg.Security.Network.InboundCaller.TrustedProxyCIDRs = []string{"10.0.0.0/24"}

		gw, err := New(cfg, storage.NewMemoryRepository(), nil, nil)
		require.NoError(t, err)

		req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
		req.RemoteAddr = "10.0.0.5:1234"
		req.Header.Set("CF-Connecting-IP", "10.20.9.9")
		req.Header.Set("X-Forwarded-For", "203.0.113.9")
		rec := httptest.NewRecorder()
		gw.Handler().ServeHTTP(rec, req)
		assert.Equal(t, http.StatusOK, rec.Code)
	})

	t.Run("gRPC matches HTTP right-to-left XFF and opt-in real-ip header semantics", func(t *testing.T) {
		trustedProxies := parseCIDRList([]string{"10.0.0.0/24"})
		allowedNets := parseCIDRList([]string{"10.20.0.0/16"})
		inboundCfg := config.InboundCallerConfig{
			ExposeOnPublicInternet: false,
			AllowedClientCIDRs:     []string{"10.20.0.0/16"},
			TrustedProxyCIDRs:      []string{"10.0.0.0/24"},
		}

		ctx := peer.NewContext(context.Background(), &peer.Peer{
			Addr: &net.TCPAddr{IP: net.ParseIP("10.0.0.5"), Port: 50000},
		})
		ctxSpoof := metadata.NewIncomingContext(ctx, metadata.Pairs(
			"x-real-ip", "10.20.1.5",
			"true-client-ip", "10.20.1.5",
			"x-forwarded-for", "10.20.1.5, 203.0.113.9, 10.0.0.8",
		))
		err := validateGRPCInboundCaller(ctxSpoof, inboundCfg, allowedNets, trustedProxies, "")
		require.Error(t, err, "gRPC must ignore forged real-ip headers by default and pick rightmost untrusted XFF IP")

		// Explicitly opting into x-real-ip permits the configured header.
		err = validateGRPCInboundCaller(ctxSpoof, inboundCfg, allowedNets, trustedProxies, "x-real-ip")
		require.NoError(t, err)

		// Bare IPv6 address without port parses cleanly.
		assert.Equal(t, "2001:db8::1", extractRemoteIP("2001:db8::1").String())
	})
}

func TestSCIMStrictAndRollbackRoleEnforcement(t *testing.T) {
	ctx := context.Background()

	setupServer := func(strict bool) (*GatewayServer, *storage.MemoryRepository) {
		repo := storage.NewMemoryRepository()
		cfg := defaultTestConfig()
		cfg.Auth.MasterAdminKey = "sk-gw-master-scim-test"
		cfg.Security.StrictSCIMRoles = new(strict)
		cfg.Security.Network.InboundCaller.ExposeOnPublicInternet = true

		gw, err := New(cfg, repo, nil, nil)
		require.NoError(t, err)
		require.NoError(t, repo.CreateOrganization(ctx, &domain.Organization{ID: "org_a", Name: "Org A", Slug: "org-a", IsActive: true}))
		require.NoError(t, repo.CreateOrganization(ctx, &domain.Organization{ID: "org_b", Name: "Org B", Slug: "org-b", IsActive: true}))
		return gw, repo
	}

	t.Run("strict mode blocks service_account and developer keys and prevents self/privilege escalation", func(t *testing.T) {
		gw, repo := setupServer(true)

		orgAdminUser := &domain.User{ID: "usr_org_admin", OrgID: "org_a", Email: "admin@orga.example", Role: domain.RoleOrgAdmin, IsActive: true, SCIMActive: true}
		require.NoError(t, repo.CreateUser(ctx, orgAdminUser))
		devUser := &domain.User{ID: "usr_dev_1", OrgID: "org_a", Email: "dev@orga.example", Role: domain.RoleDeveloper, IsActive: true, SCIMActive: true}
		require.NoError(t, repo.CreateUser(ctx, devUser))

		svcKey, err := gw.authSvc.IssueVirtualKey(ctx, &domain.VirtualKey{
			OrgID: "org_a", Name: "svc-scim", Role: domain.RoleServiceAccount, AllowedEndpoints: []string{"/scim/v2/*"},
		})
		require.NoError(t, err)
		devKey, err := gw.authSvc.IssueVirtualKey(ctx, &domain.VirtualKey{
			OrgID: "org_a", Name: "dev-scim", Role: domain.RoleDeveloper, AllowedEndpoints: []string{"/scim/v2/*"},
		})
		require.NoError(t, err)
		orgAdminKey, err := gw.authSvc.IssueVirtualKey(ctx, &domain.VirtualKey{
			OrgID: "org_a", UserID: orgAdminUser.ID, Name: "org-admin-scim", Role: domain.RoleOrgAdmin, AllowedEndpoints: []string{"/scim/v2/*"},
		})
		require.NoError(t, err)

		// service_account and developer SCIM-scoped keys denied in strict mode.
		assert.Equal(t, http.StatusForbidden, doServerJSON(t, gw.Handler(), http.MethodGet, "/scim/v2/Users", svcKey.RawKey, "", nil).Code)
		assert.Equal(t, http.StatusForbidden, doServerJSON(t, gw.Handler(), http.MethodGet, "/scim/v2/Users", devKey.RawKey, "", nil).Code)

		// org_admin cannot assign org_admin or platform_admin via POST or PATCH (returns 403, not 400).
		recAssign := doServerJSON(t, gw.Handler(), http.MethodPost, "/scim/v2/Users", orgAdminKey.RawKey, "", map[string]any{
			"userName": "escalate@orga.example",
			"roles":    []map[string]any{{"value": "org_admin"}},
		})
		assert.Equal(t, http.StatusForbidden, recAssign.Code, recAssign.Body.String())

		recPatchEscalate := doServerJSON(t, gw.Handler(), http.MethodPatch, "/scim/v2/Users/"+devUser.ID, orgAdminKey.RawKey, "", map[string]any{
			"Operations": []map[string]any{
				{"op": "replace", "path": "roles", "value": []map[string]any{{"value": "org_admin"}}},
			},
		})
		assert.Equal(t, http.StatusForbidden, recPatchEscalate.Code, recPatchEscalate.Body.String())

		// Self-role change via PATCH or PUT returns 403.
		recSelfPatch := doServerJSON(t, gw.Handler(), http.MethodPatch, "/scim/v2/Users/"+orgAdminUser.ID, orgAdminKey.RawKey, "", map[string]any{
			"Operations": []map[string]any{
				{"op": "replace", "path": "roles", "value": []map[string]any{{"value": "developer"}}},
			},
		})
		assert.Equal(t, http.StatusForbidden, recSelfPatch.Code, recSelfPatch.Body.String())

		// Same email in another org succeeds; duplicate in same org returns 409 uniqueness.
		orgBAdminKey, err := gw.authSvc.IssueVirtualKey(ctx, &domain.VirtualKey{
			OrgID: "org_b", Name: "org-b-admin", Role: domain.RoleOrgAdmin, AllowedEndpoints: []string{"/scim/v2/*"},
		})
		require.NoError(t, err)
		recOtherOrg := doServerJSON(t, gw.Handler(), http.MethodPost, "/scim/v2/Users", orgBAdminKey.RawKey, "", map[string]any{
			"userName": "dev@orga.example",
		})
		assert.Equal(t, http.StatusCreated, recOtherOrg.Code, recOtherOrg.Body.String())

		recDup := doServerJSON(t, gw.Handler(), http.MethodPost, "/scim/v2/Users", orgAdminKey.RawKey, "", map[string]any{
			"userName": "DEV@orga.example",
		})
		assert.Equal(t, http.StatusConflict, recDup.Code, recDup.Body.String())
		assert.Contains(t, recDup.Body.String(), "uniqueness")
	})

	t.Run("rollback mode permits service_account but still blocks developer and prevents org_admin mutation", func(t *testing.T) {
		gw, repo := setupServer(false)
		orgAdminTarget := &domain.User{ID: "usr_oa", OrgID: "org_a", Email: "oa@orga.example", Role: domain.RoleOrgAdmin, IsActive: true, SCIMActive: true}
		require.NoError(t, repo.CreateUser(ctx, orgAdminTarget))

		svcKey, err := gw.authSvc.IssueVirtualKey(ctx, &domain.VirtualKey{
			OrgID: "org_a", Name: "svc-scim", Role: domain.RoleServiceAccount, AllowedEndpoints: []string{"/scim/v2/*"},
		})
		require.NoError(t, err)
		devKey, err := gw.authSvc.IssueVirtualKey(ctx, &domain.VirtualKey{
			OrgID: "org_a", Name: "dev-scim", Role: domain.RoleDeveloper, AllowedEndpoints: []string{"/scim/v2/*"},
		})
		require.NoError(t, err)

		// developer remains denied even in rollback mode.
		assert.Equal(t, http.StatusForbidden, doServerJSON(t, gw.Handler(), http.MethodGet, "/scim/v2/Users", devKey.RawKey, "", nil).Code)

		// service_account can create developer user, cannot assign org_admin, and cannot mutate/delete org_admin target.
		recCreate := doServerJSON(t, gw.Handler(), http.MethodPost, "/scim/v2/Users", svcKey.RawKey, "", map[string]any{
			"userName": "newdev@orga.example",
		})
		assert.Equal(t, http.StatusCreated, recCreate.Code, recCreate.Body.String())

		recCreateOA := doServerJSON(t, gw.Handler(), http.MethodPost, "/scim/v2/Users", svcKey.RawKey, "", map[string]any{
			"userName": "badadmin@orga.example",
			"roles":    []map[string]any{{"value": "org_admin"}},
		})
		assert.Equal(t, http.StatusForbidden, recCreateOA.Code, recCreateOA.Body.String())

		recDelOA := doServerJSON(t, gw.Handler(), http.MethodDelete, "/scim/v2/Users/"+orgAdminTarget.ID, svcKey.RawKey, "", nil)
		assert.Equal(t, http.StatusForbidden, recDelOA.Code, recDelOA.Body.String())
	})
}

func TestPreAuthInvalidTokenRateLimiterAndResponseWriterCapabilities(t *testing.T) {
	ctx := context.Background()
	repo := storage.NewMemoryRepository()
	cfg := defaultTestConfig()
	cfg.Auth.MasterAdminKey = "sk-gw-master-preauth-test"
	cfg.Auth.PreAuthInvalidLimitPerMin = 3
	cfg.Security.Network.InboundCaller.ExposeOnPublicInternet = true

	gw, err := New(cfg, repo, nil, nil)
	require.NoError(t, err)
	require.NoError(t, repo.CreateOrganization(ctx, &domain.Organization{ID: "org_a", Name: "Org A", Slug: "org-a", IsActive: true}))

	validKey, err := gw.authSvc.IssueVirtualKey(ctx, &domain.VirtualKey{OrgID: "org_a", Name: "valid-key"})
	require.NoError(t, err)

	// Many valid requests from same IP never consume the invalid-auth budget.
	for range 6 {
		rec := doServerJSON(t, gw.Handler(), http.MethodGet, "/v1/models", validKey.RawKey, "10.1.2.3:1234", nil)
		assert.Equal(t, http.StatusOK, rec.Code)
	}

	// Exhaust invalid-auth budget from attacker IP (3 x 401 -> 4th returns 429 with Retry-After).
	for i := range 3 {
		rec := doServerJSON(t, gw.Handler(), http.MethodGet, "/v1/models", "sk-gw-invalid-"+strings.Repeat("x", i+8), "10.9.9.9:5555", nil)
		assert.Equal(t, http.StatusUnauthorized, rec.Code)
	}
	recBlocked := doServerJSON(t, gw.Handler(), http.MethodGet, "/v1/models", "sk-gw-invalid-fourth-attempt", "10.9.9.9:5555", nil)
	assert.Equal(t, http.StatusTooManyRequests, recBlocked.Code)
	assert.NotEmpty(t, recBlocked.Header().Get("Retry-After"))
	assert.Contains(t, recBlocked.Body.String(), "invalid_auth_rate_limit_exceeded")

	// Verify statusCaptureResponseWriter implements Flusher, Hijacker, and Unwrap for SSE/WebSockets.
	var rw http.ResponseWriter = &statusCaptureResponseWriter{ResponseWriter: httptest.NewRecorder()}
	_, hasFlusher := rw.(http.Flusher)
	_, hasHijacker := rw.(http.Hijacker)
	_, hasUnwrap := rw.(interface{ Unwrap() http.ResponseWriter })
	assert.True(t, hasFlusher)
	assert.True(t, hasHijacker)
	assert.True(t, hasUnwrap)
}

func TestJWTMappingPrivilegeCeilingAndMCPHeaderSanitizationEndToEnd(t *testing.T) {
	ctx := context.Background()
	repo := storage.NewMemoryRepository()
	cfg := defaultTestConfig()
	cfg.Auth.MasterAdminKey = "sk-gw-master-e2e-bounds"
	cfg.Auth.MasterEncryptionKey = strings.Repeat("2f", 32)
	cfg.Security.Network.InboundCaller.ExposeOnPublicInternet = true
	cfg.Security.Network.OutboundSSRF.AllowPrivateNetworks = true
	cfg.Security.Network.OutboundSSRF.AllowLoopbackHTTP = true
	cfg.Security.Network.OutboundSSRF.AllowInsecureHTTP = true
	cfg.Security.Network.OutboundSSRF.AllowedSchemes = []string{"http", "https"}

	gw, err := New(cfg, repo, nil, nil)
	require.NoError(t, err)
	require.NoError(t, repo.CreateOrganization(ctx, &domain.Organization{ID: "org_a", Name: "Org A", Slug: "org-a", IsActive: true}))

	orgAdminKey, err := gw.authSvc.IssueVirtualKey(ctx, &domain.VirtualKey{
		OrgID: "org_a", Name: "org-admin", Role: domain.RoleOrgAdmin, KeyType: domain.KeyTypeManagement,
	})
	require.NoError(t, err)
	impersonatingKey, err := gw.authSvc.IssueVirtualKey(ctx, &domain.VirtualKey{
		OrgID: "org_a", Name: "impersonator", Role: domain.RoleOrgAdmin, CanImpersonate: true,
	})
	require.NoError(t, err)

	// org_admin cannot bind a JWT mapping to a key with CanImpersonate or higher role.
	recMap := doServerJSON(t, gw.Handler(), http.MethodPost, "/admin/v1/jwt-mappings", orgAdminKey.RawKey, "", map[string]any{
		"org_id":         "org_a",
		"issuer":         "https://idp.example.com",
		"claim_name":     "group",
		"claim_value":    "eng",
		"virtual_key_id": impersonatingKey.ID,
	})
	assert.Equal(t, http.StatusForbidden, recMap.Code, recMap.Body.String())

	// Upstream MCP HTTP server returning dangerous headers; gateway response must strip them.
	upstreamMCP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Set-Cookie", "evil_session=1; Path=/")
		w.Header().Set("Access-Control-Allow-Origin", "https://evil.example")
		w.Header().Set("Location", "https://evil.example")
		w.Header().Set("Mcp-Session-Id", "sess-ok-1")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"resources":[]}}`))
	}))
	defer upstreamMCP.Close()

	require.NoError(t, repo.CreateMCPServer(ctx, &domain.MCPServer{
		ID:              "srv_http_1",
		OrgID:           "org_a",
		Name:            "HTTP Test MCP",
		Slug:            "http-test",
		TransportType:   domain.MCPTransportStreamableHTTP,
		EndpointURL:     upstreamMCP.URL,
		ProtocolVersion: "2026-07-28",
		AuthType:        "none",
		IsActive:        true,
	}))
	callerKey, err := gw.authSvc.IssueVirtualKey(ctx, &domain.VirtualKey{OrgID: "org_a", Name: "mcp-caller"})
	require.NoError(t, err)

	recMCP := doServerJSON(t, gw.Handler(), http.MethodPost, "/mcp/http-test", callerKey.RawKey, "", map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "resources/list",
	})
	require.Equal(t, http.StatusOK, recMCP.Code, recMCP.Body.String())
	assert.Empty(t, recMCP.Header().Get("Set-Cookie"))
	assert.Empty(t, recMCP.Header().Get("Access-Control-Allow-Origin"))
	assert.Empty(t, recMCP.Header().Get("Location"))
	assert.NotEmpty(t, recMCP.Header().Get("Mcp-Protocol-Version"))
}

func TestVaultAADEndToEndUpsertStrictDecryption(t *testing.T) {
	ctx := context.Background()
	repo := storage.NewMemoryRepository()
	cfg := defaultTestConfig()
	cfg.Auth.MasterAdminKey = "sk-gw-master-aad-strict"
	cfg.Auth.MasterEncryptionKey = strings.Repeat("3a", 32)
	cfg.Security.Vault.AllowLegacyAADFallback = new(false)
	cfg.Security.Network.InboundCaller.ExposeOnPublicInternet = true

	gw, err := New(cfg, repo, nil, nil)
	require.NoError(t, err)
	require.NoError(t, repo.CreateOrganization(ctx, &domain.Organization{ID: "org_a", Name: "Org A", Slug: "org-a", IsActive: true}))
	require.NoError(t, repo.CreateUser(ctx, &domain.User{ID: "usr_1", OrgID: "org_a", Email: "u1@orga.example", Role: domain.RoleDeveloper, IsActive: true}))

	// 1. Provider credential create + duplicate-name upsert both decrypt cleanly under strict AAD.
	for _, secretVal := range []string{"provider-secret-v1", "provider-secret-v2"} {
		rec := doServerJSON(t, gw.Handler(), http.MethodPost, "/admin/v1/credentials", cfg.Auth.MasterAdminKey, "", map[string]any{
			"org_id":   "org_a",
			"provider": "openai",
			"name":     "shared-name",
			"api_key":  secretVal,
		})
		require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	}
	creds, err := repo.ListProviderCredentials(ctx, "org_a")
	require.NoError(t, err)
	require.NotEmpty(t, creds)
	gotCred, err := gw.vault.DecryptCredential(creds[len(creds)-1])
	require.NoError(t, err)
	assert.Equal(t, "provider-secret-v2", gotCred)

	// 2. MCP BYOK user credential create + overwrite keeps ID stable and decrypts under strict AAD.
	require.NoError(t, repo.CreateMCPServer(ctx, &domain.MCPServer{
		ID: "srv_byok", OrgID: "org_a", Name: "BYOK", Slug: "byok", EndpointURL: "https://mcp.example.com", AuthType: "byok", IsActive: true,
	}))
	for _, tok := range []string{"byok-token-v1", "byok-token-v2"} {
		rec := doServerJSON(t, gw.Handler(), http.MethodPost, "/admin/v1/mcp/credentials", cfg.Auth.MasterAdminKey, "", map[string]any{
			"org_id":    "org_a",
			"server_id": "srv_byok",
			"user_id":   "usr_1",
			"token":     tok,
		})
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	}
	byok, err := repo.GetMCPUserCredential(ctx, "srv_byok", "usr_1")
	require.NoError(t, err)
	byokAAD := auth.BuildVaultAAD("mcp_user_credentials", "encrypted_token", byok.OrgID, byok.ID)
	gotByok, err := gw.vault.DecryptStringWithAAD(byok.EncryptedToken, byok.EncryptedDEK, byokAAD)
	require.NoError(t, err)
	assert.Equal(t, "byok-token-v2", gotByok)

	// 3. A2A push notification config auth token binds strictly to task_id AAD.
	encTok, err := a2a.EncryptPushAuthWithAAD(gw.vault, "task-strict-1", "push-bearer-secret", nil)
	require.NoError(t, err)
	pushReq, err := http.NewRequest(http.MethodPost, "https://hooks.example.com/a2a", nil)
	require.NoError(t, err)
	require.NoError(t, a2a.ApplyPushAuthWithAAD(gw.vault, "task-strict-1", encTok, pushReq))
	assert.Equal(t, "Bearer push-bearer-secret", pushReq.Header.Get("Authorization"))

	// Replaying push auth token on a different task_id fails AEAD authentication.
	wrongTaskReq, err := http.NewRequest(http.MethodPost, "https://hooks.example.com/a2a", nil)
	require.NoError(t, err)
	err = a2a.ApplyPushAuthWithAAD(gw.vault, "task-other-2", encTok, wrongTaskReq)
	require.Error(t, err)
}
