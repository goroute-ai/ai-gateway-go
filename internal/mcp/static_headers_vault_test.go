package mcp

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/goroute-ai/ai-gateway-go/internal/auth"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
)

func TestStaticHeadersVaultEncryptionAndDecryption(t *testing.T) {
	oldVault, err := auth.NewVault(strings.Repeat("ab", 32))
	if err != nil {
		t.Fatalf("NewVault old: %v", err)
	}
	newVault, err := auth.NewVault(strings.Repeat("cd", 32))
	if err != nil {
		t.Fatalf("NewVault new: %v", err)
	}

	plain := map[string]string{
		"X-API-Key": "super-secret-mcp-api-key",
		"X-Tenant":  "acme-prod",
		"X-Empty":   "",
	}
	encrypted, err := EncryptStaticHeaders(oldVault, "org_a", "srv_1", plain)
	if err != nil {
		t.Fatalf("EncryptStaticHeaders: %v", err)
	}
	if !strings.HasPrefix(encrypted["X-API-Key"], "vault:") {
		t.Fatalf("expected X-API-Key to be encrypted at rest, got %q", encrypted["X-API-Key"])
	}
	if strings.Contains(encrypted["X-API-Key"], "super-secret-mcp-api-key") {
		t.Fatal("ciphertext must not contain plaintext header secret")
	}

	// AuthResolver decrypts encrypted static headers and applies them to outbound requests.
	resolver := NewAuthResolver(oldVault, nil)
	srv := &domain.MCPServer{
		ID:            "srv_1",
		OrgID:         "org_a",
		Slug:          "enc-hdr-srv",
		AuthType:      "static",
		StaticHeaders: encrypted,
	}
	strategy, _ := resolver.ResolveStrategy(context.Background(), srv, nil, nil)
	req, _ := http.NewRequest(http.MethodPost, "https://mcp.example.com/rpc", nil)
	if err := strategy.Apply(context.Background(), req, nil); err != nil {
		t.Fatalf("Apply encrypted static headers: %v", err)
	}
	if got := req.Header.Get("X-API-Key"); got != "super-secret-mcp-api-key" {
		t.Fatalf("X-API-Key = %q, want super-secret-mcp-api-key", got)
	}

	// Cross-server AAD tamper fails closed.
	tampered := *srv
	tampered.ID = "srv_2"
	badStrategy, _ := resolver.ResolveStrategy(context.Background(), &tampered, nil, nil)
	badReq, _ := http.NewRequest(http.MethodPost, "https://mcp.example.com/rpc", nil)
	if err := badStrategy.Apply(context.Background(), badReq, nil); err == nil {
		t.Fatal("expected cross-server AAD mismatch on encrypted static headers to fail closed")
	}

	// KEK rotation re-wraps encrypted headers and upgrades legacy plaintext headers.
	mixed := map[string]string{
		"X-API-Key":      encrypted["X-API-Key"],
		"X-Legacy-Token": "legacy-plaintext-token",
	}
	rewrapped, changed, err := ReWrapStaticHeaders(oldVault, newVault, "org_a", "srv_1", mixed)
	if err != nil {
		t.Fatalf("ReWrapStaticHeaders: %v", err)
	}
	if !changed {
		t.Fatal("expected ReWrapStaticHeaders to report changed=true")
	}
	if !strings.HasPrefix(rewrapped["X-Legacy-Token"], "vault:") {
		t.Fatalf("expected legacy plaintext header to be upgraded to vault envelope, got %q", rewrapped["X-Legacy-Token"])
	}
	decryptedNew, err := DecryptStaticHeaders(newVault, "org_a", "srv_1", rewrapped)
	if err != nil {
		t.Fatalf("DecryptStaticHeaders under newVault: %v", err)
	}
	if decryptedNew["X-API-Key"] != "super-secret-mcp-api-key" || decryptedNew["X-Legacy-Token"] != "legacy-plaintext-token" {
		t.Fatalf("unexpected decrypted headers after KEK rotation: %#v", decryptedNew)
	}
}

func TestAuthResolver_AWSSigV4DecryptsRegionAndService(t *testing.T) {
	v, err := auth.NewVault(strings.Repeat("ab", 32))
	if err != nil {
		t.Fatalf("NewVault: %v", err)
	}
	cipherSecret, dek, err := v.EncryptStringWithAAD("TESTACCESSKEYID0001:synthetic-sigv4-secret-key-0001", auth.BuildVaultAAD("mcp_servers", "encrypted_auth_secret", "org_sigv4", "srv_sigv4"))
	if err != nil {
		t.Fatalf("EncryptStringWithAAD: %v", err)
	}
	encHeaders, err := EncryptStaticHeaders(v, "org_sigv4", "srv_sigv4", map[string]string{
		"x-amz-region":  "eu-west-1",
		"x-amz-service": "execute-api",
	})
	if err != nil {
		t.Fatalf("EncryptStaticHeaders: %v", err)
	}
	resolver := NewAuthResolver(v, nil)
	srv := &domain.MCPServer{
		ID:                  "srv_sigv4",
		OrgID:               "org_sigv4",
		Slug:                "sigv4-srv",
		AuthType:            "aws_sigv4",
		EncryptedAuthSecret: cipherSecret,
		EncryptedAuthDEK:    dek,
		StaticHeaders:       encHeaders,
	}
	strategy, _ := resolver.ResolveStrategy(context.Background(), srv, nil, nil)
	req, _ := http.NewRequest(http.MethodPost, "https://api.example.com/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1}`))
	if err := strategy.Apply(context.Background(), req, nil); err != nil {
		t.Fatalf("Apply aws_sigv4: %v", err)
	}
	authz := req.Header.Get("Authorization")
	if !strings.Contains(authz, "/eu-west-1/execute-api/aws4_request") {
		t.Fatalf("expected SigV4 credential scope with decrypted region+service (/eu-west-1/execute-api/aws4_request), got %q", authz)
	}
}

func TestStdioTransport_DecryptsEncryptedStaticHeaders(t *testing.T) {
	shPath, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("sh not available")
	}
	v, err := auth.NewVault(strings.Repeat("ab", 32))
	if err != nil {
		t.Fatalf("NewVault: %v", err)
	}
	encHeaders, err := EncryptStaticHeaders(v, "org_stdio", "srv_stdio", map[string]string{
		"MCP_API_TOKEN": "decrypted-stdio-token-value",
		"TZ":            "UTC",
	})
	if err != nil {
		t.Fatalf("EncryptStaticHeaders: %v", err)
	}
	scriptPath := filepath.Join(t.TempDir(), "echo-env.sh")
	script := "#!/bin/sh\nread line\nprintf '{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"token\":\"%s\",\"tz\":\"%s\"}}\\n' \"$MCP_API_TOKEN\" \"$TZ\"\n"
	if err := os.WriteFile(scriptPath, []byte(script), 0o700); err != nil {
		t.Fatalf("write temp stdio script: %v", err)
	}
	srv := &domain.MCPServer{
		ID:            "srv_stdio",
		OrgID:         "org_stdio",
		Slug:          "stdio-enc",
		TransportType: domain.MCPTransportStdio,
		EndpointURL:   "stdio://" + shPath + " " + scriptPath,
		StaticHeaders: encHeaders,
	}

	// Without vault, encrypted static headers must fail closed.
	trNoVault := NewStdioTransport(StdioSecurityPolicy{AllowedBinaries: []string{shPath}})
	if _, _, err := trNoVault.RoundTrip(context.Background(), srv, nil, nil, []byte(`{"jsonrpc":"2.0","id":1}`), nil); err == nil {
		t.Fatal("expected StdioTransport without vault to fail closed on encrypted static headers")
	}

	// With vault (wired through TransportDispatcher across SetStdioPolicy), env vars are decrypted.
	disp := NewTransportDispatcher(nil, nil, true)
	disp.SetVault(v)
	disp.SetStdioPolicy(StdioSecurityPolicy{AllowedBinaries: []string{shPath}})
	resp, _, err := disp.Dispatch(context.Background(), srv, nil, nil, []byte(`{"jsonrpc":"2.0","id":1}`), nil)
	if err != nil {
		t.Fatalf("StdioTransport Dispatch with encrypted static headers failed: %v", err)
	}
	rawRes, err := json.Marshal(resp.Result)
	if err != nil {
		t.Fatalf("marshal stdio result: %v", err)
	}
	var res map[string]string
	if err := json.Unmarshal(rawRes, &res); err != nil {
		t.Fatalf("unmarshal stdio result: %v", err)
	}
	if res["token"] != "decrypted-stdio-token-value" || res["tz"] != "UTC" {
		t.Fatalf("expected decrypted env vars in stdio subprocess, got %#v", res)
	}
}
