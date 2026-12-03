package mcp

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/goroute-ai/ai-gateway-go/internal/auth/upstream"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
)

func TestAuditM10StaticAuthRejectsAnonymousDispatch(t *testing.T) {
	resolver := NewAuthResolver(nil, nil)
	for _, tc := range []struct {
		name    string
		headers map[string]string
	}{
		{name: "no secret or headers"},
		{name: "non credential header", headers: map[string]string{"X-Tenant": "tenant-a"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			strategy, _ := resolver.ResolveStrategy(context.Background(), &domain.MCPServer{
				AuthType:      domain.MCPAuthStatic,
				StaticHeaders: tc.headers,
			}, nil, nil)
			req := httptest.NewRequest(http.MethodPost, "https://mcp.example.com", nil)
			if err := strategy.Apply(context.Background(), req, &upstream.UpstreamAuthContext{}); err == nil {
				t.Fatal("expected anonymous static authentication to fail closed")
			}
			if got := req.Header.Get("Authorization"); got != "" {
				t.Fatalf("unexpected credential emitted on failed static auth: %q", got)
			}
		})
	}
}

func TestAuditM10StaticAuthAllowsExplicitCredentialHeader(t *testing.T) {
	resolver := NewAuthResolver(nil, nil)
	strategy, _ := resolver.ResolveStrategy(context.Background(), &domain.MCPServer{
		AuthType:      domain.MCPAuthStatic,
		StaticHeaders: map[string]string{"Authorization": "Bearer synthetic-token"},
	}, nil, nil)
	req := httptest.NewRequest(http.MethodPost, "https://mcp.example.com", nil)
	if err := strategy.Apply(context.Background(), req, &upstream.UpstreamAuthContext{}); err != nil {
		t.Fatalf("explicit static credential header rejected: %v", err)
	}
	if got := req.Header.Get("Authorization"); got != "Bearer synthetic-token" {
		t.Fatalf("unexpected static authorization header: %q", got)
	}
}
