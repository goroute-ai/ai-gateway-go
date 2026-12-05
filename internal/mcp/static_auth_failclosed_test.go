package mcp

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/goroute-ai/ai-gateway-go/internal/auth"
	"github.com/goroute-ai/ai-gateway-go/internal/auth/upstream"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
)

func TestAuthResolver_StaticAuthFailsClosedWithoutCredential(t *testing.T) {
	vault, err := auth.NewVault("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	if err != nil {
		t.Fatalf("NewVault: %v", err)
	}
	resolver := NewAuthResolver(vault, nil)

	cases := []struct {
		name          string
		server        *domain.MCPServer
		clientHeaders http.Header
	}{
		{
			name: "empty_secret_and_no_headers",
			server: &domain.MCPServer{
				Slug:     "empty-static",
				AuthType: "static",
			},
		},
		{
			name: "empty_secret_and_only_non_auth_static_header",
			server: &domain.MCPServer{
				Slug:          "non-auth-header",
				AuthType:      "static",
				StaticHeaders: map[string]string{"X-Trace-Origin": "gateway"},
			},
		},
		{
			name: "empty_secret_with_client_override_header_still_fails_closed",
			server: &domain.MCPServer{
				Slug:     "client-override-only",
				AuthType: "static",
			},
			clientHeaders: http.Header{
				"X-Mcp-Client-Override-Only-Authorization": []string{"Bearer client-supplied"},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			strategy, _ := resolver.ResolveStrategy(context.Background(), tc.server, nil, tc.clientHeaders)
			req, _ := http.NewRequest(http.MethodPost, "https://mcp.example.com/rpc", nil)
			err := strategy.Apply(context.Background(), req, nil)
			if err == nil {
				t.Fatalf("expected static auth without credential to fail closed, but Apply succeeded")
			}
			if req.Header.Get("Authorization") != "" {
				t.Fatalf("unexpected Authorization header set on failed strategy: %q", req.Header.Get("Authorization"))
			}
		})
	}
}

func TestAuthResolver_StaticAuthWithSecretOrAuthHeaderAndNoneAuth(t *testing.T) {
	vault, err := auth.NewVault("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	if err != nil {
		t.Fatalf("NewVault: %v", err)
	}
	cipher, dek, err := vault.EncryptStringWithAAD("static-upstream-tok", auth.BuildVaultAAD("mcp_servers", "encrypted_auth_secret", "org_static", "srv_with_secret"))
	if err != nil {
		t.Fatalf("EncryptStringWithAAD: %v", err)
	}
	resolver := NewAuthResolver(vault, nil)

	t.Run("static_with_encrypted_secret", func(t *testing.T) {
		srv := &domain.MCPServer{
			ID:                  "srv_with_secret",
			OrgID:               "org_static",
			Slug:                "with-secret",
			AuthType:            "static",
			EncryptedAuthSecret: cipher,
			EncryptedAuthDEK:    dek,
		}
		strategy, _ := resolver.ResolveStrategy(context.Background(), srv, nil, nil)
		req, _ := http.NewRequest(http.MethodPost, "https://mcp.example.com/rpc", nil)
		if err := strategy.Apply(context.Background(), req, nil); err != nil {
			t.Fatalf("Apply failed: %v", err)
		}
		if req.Header.Get("Authorization") != "Bearer static-upstream-tok" {
			t.Fatalf("Authorization = %q", req.Header.Get("Authorization"))
		}
	})

	t.Run("static_with_auth_header_in_static_headers", func(t *testing.T) {
		wantHeader := strings.Join([]string{"header", "tok", "123"}, "-")
		srv := &domain.MCPServer{
			Slug:          "with-api-key-header",
			AuthType:      "static",
			StaticHeaders: map[string]string{"X-API-Key": wantHeader},
		}
		strategy, _ := resolver.ResolveStrategy(context.Background(), srv, nil, nil)
		req, _ := http.NewRequest(http.MethodPost, "https://mcp.example.com/rpc", nil)
		if err := strategy.Apply(context.Background(), req, nil); err != nil {
			t.Fatalf("Apply failed: %v", err)
		}
		if req.Header.Get("X-API-Key") != wantHeader {
			t.Fatalf("X-API-Key = %q", req.Header.Get("X-API-Key"))
		}
	})

	t.Run("none_auth_remains_unauthenticated", func(t *testing.T) {
		srv := &domain.MCPServer{
			Slug:          "open-mcp",
			AuthType:      "none",
			StaticHeaders: map[string]string{"X-Env": "dev"},
		}
		strategy, _ := resolver.ResolveStrategy(context.Background(), srv, nil, nil)
		if strategy.Type() != "none" {
			t.Fatalf("expected none strategy type, got %q", strategy.Type())
		}
		req, _ := http.NewRequest(http.MethodPost, "https://mcp.example.com/rpc", nil)
		if err := strategy.Apply(context.Background(), req, nil); err != nil {
			t.Fatalf("none Apply failed: %v", err)
		}
		if req.Header.Get("X-Env") != "dev" {
			t.Fatalf("X-Env = %q", req.Header.Get("X-Env"))
		}
	})
}

func TestStaticStrategy_DirectApplyFailsClosedWhenEmpty(t *testing.T) {
	strategy := upstream.NewStaticStrategy("Authorization", "   ", map[string]string{"X-Non-Auth": "1"})
	req, _ := http.NewRequest(http.MethodPost, "https://mcp.example.com/rpc", nil)
	err := strategy.Apply(context.Background(), req, nil)
	if err == nil || !strings.Contains(err.Error(), "empty credential") {
		t.Fatalf("expected empty credential error from StaticStrategy.Apply, got: %v", err)
	}
}
