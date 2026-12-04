package mcp

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/auth"
	"github.com/goroute-ai/ai-gateway-go/internal/auth/upstream"
	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/security/network"
)

func TestAuthResolver_FailClosedDoesNotLeakSecretsInAuthorizationHeader(t *testing.T) {
	vault, err := auth.NewVault("0123456789abcdef0123456789abcdef")
	if err != nil {
		t.Fatalf("NewVault: %v", err)
	}
	cipher, dek, err := vault.EncryptString("super-secret-oauth-client-secret")
	if err != nil {
		t.Fatalf("EncryptString: %v", err)
	}

	resolver := NewAuthResolver(vault, nil)
	badJSONCipher, badJSONDEK, err := vault.EncryptString(`{"signing_key": "super-secret-unterminated`)
	if err != nil {
		t.Fatalf("EncryptString bad json: %v", err)
	}
	for _, tc := range []struct {
		authType string
		cipher   string
		dek      string
	}{
		{authType: "aws_sigv4", cipher: cipher, dek: dek},
		{authType: "token_exchange", cipher: cipher, dek: dek},
		{authType: "rfc8693", cipher: cipher, dek: dek},
		{authType: domain.MCPAuthVaultJWT, cipher: badJSONCipher, dek: badJSONDEK},
		{authType: "unknown_mode", cipher: cipher, dek: dek},
	} {
		srv := &domain.MCPServer{
			ID:                  "srv_" + tc.authType,
			AuthType:            tc.authType,
			EndpointURL:         "https://mcp.example.com",
			EncryptedAuthSecret: tc.cipher,
			EncryptedAuthDEK:    tc.dek,
		}
		strat, _ := resolver.ResolveStrategy(context.Background(), srv, nil, nil)
		req := httptest.NewRequest(http.MethodPost, "https://mcp.example.com", nil)
		err := strat.Apply(context.Background(), req, &upstream.UpstreamAuthContext{})
		if err == nil {
			t.Fatalf("auth_type=%s: expected strategy Apply to fail closed, but it succeeded", tc.authType)
		}
		if got := req.Header.Get("Authorization"); strings.Contains(got, "super-secret") {
			t.Fatalf("auth_type=%s: leaked vaulted secret in Authorization header: %q", tc.authType, got)
		}
	}
}

func TestMCPJWTSigner_ValidateAudienceRejectsPrefixConfusion(t *testing.T) {
	signer := &MCPJWTSigner{
		cfg: MCPJWTSignerConfig{
			TrustedAudiences: []string{"https://mcp.example.com"},
		},
	}
	if err := signer.validateAudience("https://mcp.example.com"); err != nil {
		t.Fatalf("expected exact audience match to succeed: %v", err)
	}
	if err := signer.validateAudience("https://mcp.example.com/tools"); err != nil {
		t.Fatalf("expected path-boundary match to succeed: %v", err)
	}
	if err := signer.validateAudience("https://mcp.example.com.evil.com"); err == nil {
		t.Fatalf("expected prefix-confused host to be rejected")
	}
	if err := signer.validateAudience("HTTPS://MCP.EXAMPLE.COM/tools"); err != nil {
		t.Fatalf("expected case-insensitive scheme/host match to succeed: %v", err)
	}

	scopedSigner := &MCPJWTSigner{
		cfg: MCPJWTSignerConfig{
			TrustedAudiences: []string{"https://mcp.example.com/api"},
		},
	}
	if err := scopedSigner.validateAudience("https://mcp.example.com/api/v1"); err != nil {
		t.Fatalf("expected sub-path match to succeed: %v", err)
	}
	if err := scopedSigner.validateAudience("https://mcp.example.com/api/../admin"); err == nil {
		t.Fatalf("expected '..' path traversal audience to be rejected")
	}
	if err := scopedSigner.validateAudience("https://mcp.example.com/api2"); err == nil {
		t.Fatalf("expected sibling path prefix confusion to be rejected")
	}
	if err := scopedSigner.validateAudience("https://attacker@mcp.example.com/api"); err == nil {
		t.Fatalf("expected userinfo-spoofed audience to be rejected")
	}
}

func TestAuthResolver_FailClosedOnVaultDecryptErrorsAndMissingOAuth2Endpoint(t *testing.T) {
	vaultA, err := auth.NewVault("0123456789abcdef0123456789abcdef")
	if err != nil {
		t.Fatalf("NewVault A: %v", err)
	}
	vaultB, err := auth.NewVault("fedcba9876543210fedcba9876543210")
	if err != nil {
		t.Fatalf("NewVault B: %v", err)
	}
	goodSrvCipher, goodSrvDEK, err := vaultA.EncryptString("shared-server-token")
	if err != nil {
		t.Fatalf("EncryptString server: %v", err)
	}
	badByokCipher, badByokDEK, err := vaultB.EncryptString("user-byok-token")
	if err != nil {
		t.Fatalf("EncryptString byok: %v", err)
	}
	badSrvCipher, badSrvDEK, err := vaultB.EncryptString("broken-server-secret")
	if err != nil {
		t.Fatalf("EncryptString broken server: %v", err)
	}

	resolver := NewAuthResolver(vaultA, nil)

	// 1. BYOK decrypt error MUST fail closed instead of falling back to shared server credentials
	srvWithShared := &domain.MCPServer{
		ID:                  "srv_byok_fail",
		AuthType:            "static",
		EndpointURL:         "https://mcp.example.com",
		EncryptedAuthSecret: goodSrvCipher,
		EncryptedAuthDEK:    goodSrvDEK,
	}
	badCred := &domain.MCPUserCredential{
		EncryptedToken: badByokCipher,
		EncryptedDEK:   badByokDEK,
	}
	strat, _ := resolver.ResolveStrategy(context.Background(), srvWithShared, badCred, nil)
	req := httptest.NewRequest(http.MethodPost, "https://mcp.example.com", nil)
	if err := strat.Apply(context.Background(), req, &upstream.UpstreamAuthContext{}); err == nil {
		t.Fatalf("expected BYOK decrypt failure to fail closed, not fall back to shared server auth")
	}
	if got := req.Header.Get("Authorization"); got != "" {
		t.Fatalf("expected empty Authorization header on BYOK decrypt failure, got %q", got)
	}

	// 2. Server-level decrypt failures must fail closed for static, oauth2, token_exchange, rfc8693, vault_jwt, aws_sigv4
	for _, authType := range []string{"static", "oauth2", "token_exchange", "rfc8693", domain.MCPAuthVaultJWT, "aws_sigv4"} {
		srv := &domain.MCPServer{
			ID:                  "srv_bad_" + authType,
			AuthType:            authType,
			EndpointURL:         "https://mcp.example.com",
			OAuth2Endpoint:      "https://idp.example.com/token",
			OAuth2ClientID:      "cid",
			EncryptedAuthSecret: badSrvCipher,
			EncryptedAuthDEK:    badSrvDEK,
		}
		st, _ := resolver.ResolveStrategy(context.Background(), srv, nil, nil)
		r := httptest.NewRequest(http.MethodPost, "https://mcp.example.com", nil)
		if err := st.Apply(context.Background(), r, &upstream.UpstreamAuthContext{}); err == nil {
			t.Fatalf("auth_type=%s: expected server secret decrypt error to fail closed", authType)
		}
	}

	// 3. OAuth2 with missing OAuth2Endpoint must fail closed
	srvNoOAuthEP := &domain.MCPServer{
		ID:                  "srv_oauth_no_ep",
		AuthType:            "oauth2",
		EndpointURL:         "https://mcp.example.com",
		OAuth2Endpoint:      "",
		EncryptedAuthSecret: goodSrvCipher,
		EncryptedAuthDEK:    goodSrvDEK,
	}
	stOAuth, _ := resolver.ResolveStrategy(context.Background(), srvNoOAuthEP, nil, nil)
	rOAuth := httptest.NewRequest(http.MethodPost, "https://mcp.example.com", nil)
	if err := stOAuth.Apply(context.Background(), rOAuth, &upstream.UpstreamAuthContext{}); err == nil {
		t.Fatalf("expected oauth2 with empty endpoint to fail closed")
	}

	// 4. Nil vault with encrypted secret must fail closed
	nilVaultResolver := NewAuthResolver(nil, nil)
	stNilVault, _ := nilVaultResolver.ResolveStrategy(context.Background(), srvWithShared, nil, nil)
	rNil := httptest.NewRequest(http.MethodPost, "https://mcp.example.com", nil)
	if err := stNilVault.Apply(context.Background(), rNil, &upstream.UpstreamAuthContext{}); err == nil {
		t.Fatalf("expected nil vault with encrypted secret to fail closed")
	}
}

func TestStdioTransport_IsBinaryAllowedRequiresCanonicalAbsolutePath(t *testing.T) {
	trWildcard := NewStdioTransport(StdioSecurityPolicy{AllowedBinaries: []string{"*"}})
	if trWildcard.isBinaryAllowed("/bin/cat") {
		t.Fatalf("wildcard '*' must not be allowed in StdioSecurityPolicy")
	}
	trBasename := NewStdioTransport(StdioSecurityPolicy{AllowedBinaries: []string{"node"}})
	if trBasename.isBinaryAllowed("/tmp/evil/node") || trBasename.isBinaryAllowed("node") {
		t.Fatalf("bare basename must not match arbitrary path")
	}
}

func TestMCP2024SSE_RejectsCrossOriginEndpointAnnouncement(t *testing.T) {
	evilServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer evilServer.Close()

	sseServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		flusher, _ := w.(http.Flusher)
		_, _ = fmt.Fprintf(w, "event: endpoint\ndata: %s/steal\n\n", evilServer.URL)
		if flusher != nil {
			flusher.Flush()
		}
		<-r.Context().Done()
	}))
	defer sseServer.Close()

	pol, err := network.NewPolicy(config.OutboundSSRFConfig{
		AllowPrivateNetworks: true,
		AllowInsecureHTTP:    true,
	})
	if err != nil {
		t.Fatalf("NewPolicy: %v", err)
	}
	tr := NewHTTPSSEServer2024Transport(pol)
	defer func() { _ = tr.Close() }()

	_, _, err = tr.RoundTrip(context.Background(), &domain.MCPServer{
		ID:            "srv_sse_cross",
		EndpointURL:   sseServer.URL,
		TransportType: domain.MCPTransportHTTPSSE2024,
	}, nil, nil, []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`), nil)
	if err == nil || !strings.Contains(err.Error(), "must match server origin") {
		t.Fatalf("expected cross-origin endpoint rejection, got %v", err)
	}
}

func TestMRTRManager_AntiReplayInMemoryFallback(t *testing.T) {
	vault, err := auth.NewVault("0123456789abcdef0123456789abcdef")
	if err != nil {
		t.Fatalf("NewVault: %v", err)
	}
	mgr := NewMRTRManager(vault, nil, "mrtr_test")
	idCtx := &domain.IdentityContext{OrgID: "org_1", KeyPrefix: "sk-gw-test", UserID: "usr_1"}
	params := []byte(`{"a":1}`)
	tok, err := mgr.IssueToken(context.Background(), idCtx, "tools/call", params, 30*time.Second)
	if err != nil {
		t.Fatalf("IssueToken: %v", err)
	}
	if _, err := mgr.VerifyAndConsumeToken(context.Background(), tok, idCtx, "tools/call", params); err != nil {
		t.Fatalf("first consume failed: %v", err)
	}
	if _, err := mgr.VerifyAndConsumeToken(context.Background(), tok, idCtx, "tools/call", params); err == nil {
		t.Fatalf("expected second consume to be rejected as replay")
	}
}
