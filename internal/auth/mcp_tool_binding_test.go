package auth_test

import (
	"testing"

	"github.com/goroute-ai/ai-gateway-go/internal/auth"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

func TestAuthorizeMCPTool_StructuredServerToolBinding(t *testing.T) {
	rbac := auth.NewRBACEngine(storage.NewMemoryRepository())

	cases := []struct {
		name       string
		patterns   []string
		serverSlug string
		toolName   string
		wantAllow  bool
	}{
		{
			name:       "exact server wildcard permits matching server",
			patterns:   []string{"prod:*"},
			serverSlug: "prod",
			toolName:   "delete_db",
			wantAllow:  true,
		},
		{
			name:       "colon inside tool name cannot spoof server prefix",
			patterns:   []string{"prod:*"},
			serverSlug: "evil",
			toolName:   "prod:delete_db",
			wantAllow:  false,
		},
		{
			name:       "colon inside tool name cannot match exact server:tool grant",
			patterns:   []string{"prod:read_secret"},
			serverSlug: "evil",
			toolName:   "prod:read_secret",
			wantAllow:  false,
		},
		{
			name:       "server slug prefix collision does not match",
			patterns:   []string{"prod:*"},
			serverSlug: "prod-evil",
			toolName:   "list",
			wantAllow:  false,
		},
		{
			name:       "server scoped tool prefix wildcard permits matching tool",
			patterns:   []string{"prod:read_*"},
			serverSlug: "prod",
			toolName:   "read_users",
			wantAllow:  true,
		},
		{
			name:       "server scoped tool prefix wildcard rejects wrong server even with spoofed tool",
			patterns:   []string{"prod:read_*"},
			serverSlug: "staging",
			toolName:   "prod:read_users",
			wantAllow:  false,
		},
		{
			name:       "wildcard server with tool prefix matches",
			patterns:   []string{"*:read_*"},
			serverSlug: "docs",
			toolName:   "read_page",
			wantAllow:  true,
		},
		{
			name:       "unqualified tool prefix matches tool name",
			patterns:   []string{"read_*"},
			serverSlug: "docs",
			toolName:   "read_page",
			wantAllow:  true,
		},
		{
			name:       "unqualified tool prefix rejects non-matching tool",
			patterns:   []string{"read_*"},
			serverSlug: "docs",
			toolName:   "write_page",
			wantAllow:  false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			idCtx := &domain.IdentityContext{
				OrgID:              "org_1",
				KeyPrefix:          "sk-gw-test",
				KeyAllowedMCPTools: tc.patterns,
			}
			err := rbac.AuthorizeMCPTool(idCtx, tc.serverSlug, tc.toolName)
			if tc.wantAllow && err != nil {
				t.Fatalf("expected allow for (%q, %q) with patterns %v, got %v", tc.serverSlug, tc.toolName, tc.patterns, err)
			}
			if !tc.wantAllow && err == nil {
				t.Fatalf("expected deny for (%q, %q) with patterns %v, got allow", tc.serverSlug, tc.toolName, tc.patterns)
			}
		})
	}
}
