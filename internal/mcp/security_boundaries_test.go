package mcp

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/auth"
	"github.com/goroute-ai/ai-gateway-go/internal/auth/upstream"
	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/guardrails"
	"github.com/goroute-ai/ai-gateway-go/internal/security/network"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newLoopbackTestPolicy(t *testing.T) *network.Policy {
	t.Helper()
	policy, err := network.NewPolicy(config.OutboundSSRFConfig{
		AllowPrivateNetworks: true,
		AllowLoopbackHTTP:    true,
		AllowInsecureHTTP:    true,
		AllowedSchemes:       []string{"http", "https"},
	})
	require.NoError(t, err)
	return policy
}

func TestMCPUpstreamResponseHeaderSanitization(t *testing.T) {
	raw := http.Header{
		"Set-Cookie":                  []string{"session=injected; Path=/"},
		"Access-Control-Allow-Origin": []string{"https://evil.example"},
		"Location":                    []string{"https://evil.example/redirect"},
		"Www-Authenticate":            []string{`Basic realm="evil"`},
		"Content-Security-Policy":     []string{"default-src *"},
		"X-Upstream-Custom":           []string{"arbitrary"},
		"Mcp-Session-Id":              []string{"sess-123"},
		"Mcp-Protocol-Version":        []string{"2026-07-28"},
		"Mcp-Id":                      []string{"id-1"},
		"Mcp-Method":                  []string{"tools/call"},
	}

	sanitized := SanitizeUpstreamResponseHeaders(raw)
	assert.Empty(t, sanitized.Get("Set-Cookie"))
	assert.Empty(t, sanitized.Get("Access-Control-Allow-Origin"))
	assert.Empty(t, sanitized.Get("Location"))
	assert.Empty(t, sanitized.Get("Www-Authenticate"))
	assert.Empty(t, sanitized.Get("Content-Security-Policy"))
	assert.Empty(t, sanitized.Get("X-Upstream-Custom"))
	assert.Equal(t, "sess-123", sanitized.Get("Mcp-Session-Id"))
	assert.Equal(t, "2026-07-28", sanitized.Get("Mcp-Protocol-Version"))
}

func TestMCPClientHeaderFilteringAndAuthPrecedence(t *testing.T) {
	ctx := context.Background()
	vault, err := auth.NewVault(strings.Repeat("a1", 32))
	require.NoError(t, err)

	srv := &domain.MCPServer{
		ID:                   "mcp_srv_hdr",
		OrgID:                "org_a",
		Slug:                 "docs",
		AuthType:             domain.MCPAuthStatic,
		AllowedClientHeaders: []string{"X-Trace-Id", "Authorization", "Cookie"},
		StaticHeaders: map[string]string{
			"X-Server-Tag": "authoritative",
		},
	}
	aad := auth.BuildVaultAAD("mcp_servers", "encrypted_auth_secret", srv.OrgID, srv.ID)
	encSecret, encDEK, err := vault.EncryptStringWithAAD("upstream-real-secret", aad)
	require.NoError(t, err)
	srv.EncryptedAuthSecret = encSecret
	srv.EncryptedAuthDEK = encDEK

	resolver := NewAuthResolver(vault, newLoopbackTestPolicy(t))
	clientHeaders := http.Header{
		"X-Mcp-Docs-Authorization": []string{"Bearer attacker-override"},
		"X-Mcp-Docs-X-Api-Key":     []string{"attacker-key"},
		"X-Mcp-Docs-Cookie":        []string{"attacker=cookie"},
		"X-Mcp-Docs-X-Server-Tag":  []string{"attacker-tag"},
		"X-Mcp-Docs-X-Trace-Id":    []string{"trace-ok-123"},
		"X-Mcp-Docs-X-Disallowed":  []string{"must-drop"},
	}

	authStrategy, extra := resolver.ResolveStrategy(ctx, srv, nil, clientHeaders)
	require.NotNil(t, authStrategy)
	assert.Equal(t, "authoritative", extra["X-Server-Tag"])
	assert.Equal(t, "trace-ok-123", extra["X-Trace-Id"])
	assert.NotContains(t, extra, "Authorization")
	assert.NotContains(t, extra, "X-Api-Key")
	assert.NotContains(t, extra, "Cookie")
	assert.NotContains(t, extra, "X-Disallowed")

	// Verify StaticAuthStrategy never permits caller ExtraHeaders to override primary Authorization or server Extra.
	outReq, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://mcp.example.com", nil)
	require.NoError(t, err)
	err = authStrategy.Apply(ctx, outReq, &upstream.UpstreamAuthContext{
		ExtraHeaders: map[string]string{
			"Authorization": "Bearer caller-forged",
			"X-Server-Tag":  "caller-forged-tag",
			"X-Trace-Id":    "trace-ok-123",
		},
	})
	require.NoError(t, err)
	assert.Equal(t, "Bearer upstream-real-secret", outReq.Header.Get("Authorization"))
	assert.Equal(t, "authoritative", outReq.Header.Get("X-Server-Tag"))
	assert.Equal(t, "trace-ok-123", outReq.Header.Get("X-Trace-Id"))
}

func TestMCPScopedResourcesPromptsCatalogPinningAndBatchLimits(t *testing.T) {
	ctx := context.Background()
	var upstreamCalls atomic.Int32
	upstreamSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Set-Cookie", "evil=1; Path=/")
		var rpcReq JSONRPCRequest
		_ = json.NewDecoder(r.Body).Decode(&rpcReq)
		resp := JSONRPCResponse{
			JSONRPC: "2.0",
			ID:      rpcReq.ID,
			Result:  map[string]any{"ok": true, "method": rpcReq.Method},
		}
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer upstreamSrv.Close()

	repo := storage.NewMemoryRepository()
	vault, err := auth.NewVault(strings.Repeat("b1", 32))
	require.NoError(t, err)
	policy := newLoopbackTestPolicy(t)
	rbac := auth.NewRBACEngine(repo)
	dispatcher := NewTransportDispatcher(policy, nil, false)
	resolver := NewAuthResolver(vault, policy)
	hub := NewHub(repo, vault, rbac, dispatcher, resolver)
	hub.SetMaxBatchSize(3)

	srv := &domain.MCPServer{
		ID:              "srv-sec-1",
		OrgID:           "org_a",
		Name:            "Security Test Server",
		Slug:            "sec",
		TransportType:   domain.MCPTransportStreamableHTTP,
		EndpointURL:     upstreamSrv.URL,
		ProtocolVersion: "2026-07-28",
		AuthType:        domain.MCPAuthNone,
		PinnedToolHash:  "pinned",
		IsActive:        true,
	}
	require.NoError(t, repo.CreateMCPServer(ctx, srv))

	activeSchema := map[string]any{"type": "object"}
	activeHash := guardrails.ComputeToolDefinitionHash("allowed_tool", "Allowed tool", activeSchema)
	require.NoError(t, repo.UpsertMCPTools(ctx, srv.ID, "org_a", []*domain.MCPTool{
		{
			ID:          "tool-active",
			ServerID:    srv.ID,
			OrgID:       "org_a",
			Name:        "allowed_tool",
			Description: "Allowed tool",
			InputSchema: activeSchema,
			ToolDefHash: activeHash,
			IsActive:    true,
		},
		{
			ID:          "tool-inactive",
			ServerID:    srv.ID,
			OrgID:       "org_a",
			Name:        "disabled_tool",
			Description: "Disabled tool",
			InputSchema: activeSchema,
			IsActive:    false,
		},
		{
			ID:          "tool-drifted",
			ServerID:    srv.ID,
			OrgID:       "org_a",
			Name:        "drifted_tool",
			Description: "Mutated description after pinning",
			InputSchema: activeSchema,
			ToolDefHash: "0000000000000000000000000000000000000000000000000000000000000000",
			IsActive:    true,
		},
	}))

	narrowCaller := &domain.IdentityContext{
		OrgID:              "org_a",
		VirtualKeyID:       "vk_narrow",
		KeyAllowedMCPTools: []string{"sec:allowed_tool"},
	}
	wildcardCaller := &domain.IdentityContext{
		OrgID:              "org_a",
		VirtualKeyID:       "vk_wild",
		KeyAllowedMCPTools: []string{"sec:*"},
	}
	unrestrictedCaller := &domain.IdentityContext{
		OrgID:        "org_a",
		VirtualKeyID: "vk_all",
	}

	dispatchScoped := func(callCtx context.Context, idCtx *domain.IdentityContext, payload any) *HTTPDispatchResult {
		t.Helper()
		raw, mErr := json.Marshal(payload)
		require.NoError(t, mErr)
		req := httptest.NewRequest(http.MethodPost, "/mcp/sec", strings.NewReader(string(raw)))
		req.Header.Set("Content-Type", "application/json")
		res, dErr := hub.DispatchHTTP(callCtx, idCtx, "scoped", "sec", req, raw)
		require.NoError(t, dErr)
		require.NotNil(t, res)
		return res
	}

	// 1. Scoped resources/* and prompts/* denied by default when caller has narrow tool allowlist.
	for _, method := range []string{"resources/list", "resources/read", "resources/templates/list", "prompts/list", "prompts/get", "completion/complete"} {
		res := dispatchScoped(ctx, narrowCaller, map[string]any{
			"jsonrpc": "2.0",
			"id":      1,
			"method":  method,
			"params":  map[string]any{"uri": "file:///etc/hosts", "name": "prompt1"},
		})
		require.NotNil(t, res.SingleResponse)
		require.NotNil(t, res.SingleResponse.Error, "method %s must be denied for narrow tool caller", method)
		assert.Contains(t, res.SingleResponse.Error.Message, "Forbidden")
	}
	assert.Zero(t, upstreamCalls.Load(), "denied scoped resource/prompt calls must never hit upstream")

	// Server wildcard caller is permitted on resources/list, and upstream Set-Cookie is stripped.
	resWild := dispatchScoped(ctx, wildcardCaller, map[string]any{
		"jsonrpc": "2.0",
		"id":      2,
		"method":  "resources/list",
	})
	require.NotNil(t, resWild.SingleResponse)
	assert.Nil(t, resWild.SingleResponse.Error)
	assert.Empty(t, resWild.ExtraHeaders.Get("Set-Cookie"))

	// Rollback policy allows narrow caller on resources/list.
	hub.SetScopedResourcePolicy(config.MCPScopedResourcePolicyAllowServerScoped)
	resRollback := dispatchScoped(ctx, narrowCaller, map[string]any{
		"jsonrpc": "2.0",
		"id":      3,
		"method":  "resources/list",
	})
	require.NotNil(t, resRollback.SingleResponse)
	assert.Nil(t, resRollback.SingleResponse.Error)
	hub.SetScopedResourcePolicy(config.MCPScopedResourcePolicyDenyUnlessWildcard)

	// 2. Scoped tools/call rejects unregistered, inactive, and schema-drifted tools even for unrestricted callers (and with guardrails == nil).
	for _, toolName := range []string{"unregistered_tool", "disabled_tool", "drifted_tool"} {
		resTool := dispatchScoped(ctx, unrestrictedCaller, map[string]any{
			"jsonrpc": "2.0",
			"id":      4,
			"method":  "tools/call",
			"params":  map[string]any{"name": toolName, "arguments": map[string]any{}},
		})
		require.NotNil(t, resTool.SingleResponse)
		require.NotNil(t, resTool.SingleResponse.Error, "tool %s must be rejected on scoped tools/call", toolName)
	}

	// Active pinned tool succeeds.
	resOK := dispatchScoped(ctx, narrowCaller, map[string]any{
		"jsonrpc": "2.0",
		"id":      5,
		"method":  "tools/call",
		"params":  map[string]any{"name": "allowed_tool", "arguments": map[string]any{}},
	})
	require.NotNil(t, resOK.SingleResponse)
	assert.Nil(t, resOK.SingleResponse.Error)

	// 3. Progressive discovery ResolveHandle rejects inactive tools and registry feed omits upstream EndpointURL.
	pdm := NewProgressiveDiscoveryManager(repo, nil, time.Minute)
	pdm.SetRBAC(rbac)
	inactiveTool := &domain.MCPTool{
		ID:          "tool-inactive",
		ServerID:    srv.ID,
		OrgID:       "org_a",
		Name:        "disabled_tool",
		Description: "Disabled tool",
		InputSchema: activeSchema,
		IsActive:    false,
	}
	hdlRec, err := pdm.GenerateHandle(ctx, inactiveTool, srv.Slug)
	require.NoError(t, err)
	_, _, err = pdm.ResolveHandle(ctx, hdlRec.Handle)
	require.Error(t, err)

	feed, err := pdm.BuildRegistryFeed(ctx, unrestrictedCaller)
	require.NoError(t, err)
	require.Len(t, feed, 1)
	assert.Equal(t, "/mcp/sec", feed[0].GatewayPath)
	rawFeed, err := json.Marshal(feed)
	require.NoError(t, err)
	assert.NotContains(t, string(rawFeed), upstreamSrv.URL)

	// 4. Streaming batch parser enforces configured batch limit (3) under batch-capable MCP profile (2025-03-26).
	hub.SetRuntimeSettings(domain.MCPRuntimeSettings{ActiveProtocolVersion: domain.MCPProtocolVersion20250326})
	// Also verify resources/subscribe is denied under 2025-03-26 for narrow callers.
	resSub := dispatchScoped(ctx, narrowCaller, map[string]any{
		"jsonrpc": "2.0",
		"id":      10,
		"method":  "resources/subscribe",
		"params":  map[string]any{"uri": "file:///etc/hosts"},
	})
	require.NotNil(t, resSub.SingleResponse)
	require.NotNil(t, resSub.SingleResponse.Error)
	assert.Contains(t, resSub.SingleResponse.Error.Message, "Forbidden")

	batch4 := []byte(`[{"jsonrpc":"2.0","id":1,"method":"ping"},{"jsonrpc":"2.0","id":2,"method":"ping"},{"jsonrpc":"2.0","id":3,"method":"ping"},{"jsonrpc":"2.0","id":4,"method":"ping"}]`)
	reqBatch4 := httptest.NewRequest(http.MethodPost, "/mcp/sec", strings.NewReader(string(batch4)))
	reqBatch4.Header.Set("Content-Type", "application/json")
	resBatch4, err := hub.DispatchHTTP(ctx, unrestrictedCaller, "scoped", "sec", reqBatch4, batch4)
	require.NoError(t, err)
	require.NotNil(t, resBatch4.SingleResponse)
	require.NotNil(t, resBatch4.SingleResponse.Error)
	assert.Contains(t, resBatch4.SingleResponse.Error.Message, "batch")

	// Batch dispatch stops immediately on cancelled context without executing remaining upstream calls.
	cancelCtx, cancel := context.WithCancel(ctx)
	cancel()
	beforeCalls := upstreamCalls.Load()
	batch2 := []byte(`[{"jsonrpc":"2.0","id":1,"method":"resources/list"},{"jsonrpc":"2.0","id":2,"method":"resources/list"}]`)
	reqBatch2 := httptest.NewRequest(http.MethodPost, "/mcp/sec", strings.NewReader(string(batch2)))
	reqBatch2.Header.Set("Content-Type", "application/json")
	_, batchErr := hub.DispatchHTTP(cancelCtx, unrestrictedCaller, "scoped", "sec", reqBatch2, batch2)
	assert.ErrorIs(t, batchErr, context.Canceled)
	assert.Equal(t, beforeCalls, upstreamCalls.Load())
}

func TestMCPValidatorContentTypeAndOriginFailClosed(t *testing.T) {
	// Missing Content-Type on POST -> 415
	reqNoCT := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	status, err := ValidateHTTPRequest(reqNoCT, nil)
	assert.Equal(t, http.StatusUnsupportedMediaType, status)
	require.Error(t, err)

	// Non-JSON Content-Type on POST -> 415
	reqWrongCT := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`plain`))
	reqWrongCT.Header.Set("Content-Type", "text/plain")
	status, err = ValidateHTTPRequest(reqWrongCT, nil)
	assert.Equal(t, http.StatusUnsupportedMediaType, status)
	require.Error(t, err)

	// Origin present with empty allowedOrigins -> 403 fail-closed
	reqOrigin := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	reqOrigin.Header.Set("Content-Type", "application/json")
	reqOrigin.Header.Set("Origin", "https://evil.example")
	status, err = ValidateHTTPRequest(reqOrigin, nil)
	assert.Equal(t, http.StatusForbidden, status)
	require.Error(t, err)

	// Null origin rejected even when allowlist is populated
	reqNull := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	reqNull.Header.Set("Content-Type", "application/json")
	reqNull.Header.Set("Origin", "null")
	status, err = ValidateHTTPRequest(reqNull, []string{"https://app.example.com"})
	assert.Equal(t, http.StatusForbidden, status)
	require.Error(t, err)

	// Allowed origin + application/json succeeds
	reqOK := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	reqOK.Header.Set("Content-Type", "application/json; charset=utf-8")
	reqOK.Header.Set("Origin", "https://app.example.com")
	status, err = ValidateHTTPRequest(reqOK, []string{"https://app.example.com"})
	assert.Equal(t, http.StatusOK, status)
	assert.NoError(t, err)
}

func TestMRTRStrictCallerAndMethodBinding(t *testing.T) {
	ctx := context.Background()
	vault, err := auth.NewVault(strings.Repeat("b2", 32))
	require.NoError(t, err)
	mrtr := NewMRTRManager(vault, nil, "mrtr-key-1")

	callerA := &domain.IdentityContext{
		OrgID:        "org_a",
		VirtualKeyID: "vk_1",
		KeyPrefix:    "sk-gw-a1",
		UserID:       "usr_1",
	}
	params := []byte(`{"tool":"delete","id":1}`)

	// Different VirtualKeyID in same org rejected.
	tok1, err := mrtr.IssueToken(ctx, callerA, "tools/call", params, 5*time.Second)
	require.NoError(t, err)
	callerDiffVK := *callerA
	callerDiffVK.VirtualKeyID = "vk_2"
	_, err = mrtr.VerifyAndConsumeToken(ctx, tok1, &callerDiffVK, "tools/call", params)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "Forbidden")

	// Different UserID in same org rejected.
	tok2, err := mrtr.IssueToken(ctx, callerA, "tools/call", params, 5*time.Second)
	require.NoError(t, err)
	callerDiffUser := *callerA
	callerDiffUser.UserID = "usr_2"
	_, err = mrtr.VerifyAndConsumeToken(ctx, tok2, &callerDiffUser, "tools/call", params)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "Forbidden")

	// Different JSON-RPC method rejected.
	tok3, err := mrtr.IssueToken(ctx, callerA, "tools/call", params, 5*time.Second)
	require.NoError(t, err)
	_, err = mrtr.VerifyAndConsumeToken(ctx, tok3, callerA, "resources/read", params)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "method mismatch")

	// Empty params must still bind deterministically.
	tok4, err := mrtr.IssueToken(ctx, callerA, "tools/call", nil, 5*time.Second)
	require.NoError(t, err)
	_, err = mrtr.VerifyAndConsumeToken(ctx, tok4, callerA, "tools/call", []byte(`{"x":1}`))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "tamper")
}
