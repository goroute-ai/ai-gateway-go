package auth_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/goroute-ai/ai-gateway-go/internal/auth"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

func assertDelegatedProjectCeiling(t *testing.T, rbac *auth.RBACEngine, narrowed *domain.IdentityContext) {
	t.Helper()
	if err := rbac.AuthorizeMCPServer(narrowed, "srv-a"); err != nil {
		t.Fatalf("expected srv-a allowed, got %v", err)
	}
	if err := rbac.AuthorizeMCPServer(narrowed, "srv-b"); err == nil {
		t.Fatal("expected srv-b denied (blocked by Project ceiling and cleared dynamic grant)")
	}
	if err := rbac.AuthorizeA2AAgent(narrowed, "agent-a"); err != nil {
		t.Fatalf("expected agent-a allowed, got %v", err)
	}
	if err := rbac.AuthorizeA2AAgent(narrowed, "agent-b"); err == nil {
		t.Fatal("expected agent-b denied (blocked by Project ceiling and cleared dynamic grant)")
	}
}

func assertDelegatedTeamDimensions(t *testing.T, rbac *auth.RBACEngine, narrowed *domain.IdentityContext) {
	t.Helper()
	if err := rbac.AuthorizeMCPTool(narrowed, "srv-a", "read_docs"); err != nil {
		t.Fatalf("expected srv-a:read_docs allowed, got %v", err)
	}
	if err := rbac.AuthorizeMCPTool(narrowed, "srv-a", "write_secret"); err == nil {
		t.Fatal("expected srv-a:write_secret denied after team narrowing")
	}
	if err := rbac.AuthorizeMCPToolset(narrowed, "ts-read"); err != nil {
		t.Fatalf("expected ts-read allowed, got %v", err)
	}
	if err := rbac.AuthorizeMCPToolset(narrowed, "ts-write"); err == nil {
		t.Fatal("expected ts-write denied after team narrowing")
	}
	if len(narrowed.KeyAllowedDeployments) != 1 || narrowed.KeyAllowedDeployments[0] != "dep-west-1" {
		t.Fatalf("KeyAllowedDeployments = %v, want [dep-west-1]", narrowed.KeyAllowedDeployments)
	}
	if len(narrowed.TeamAllowedDeployments) != 1 || narrowed.TeamAllowedDeployments[0] != "dep-west-1" {
		t.Fatalf("TeamAllowedDeployments = %v, want [dep-west-1]", narrowed.TeamAllowedDeployments)
	}
	if narrowed.TeamMCPRPMLimit != 10 || narrowed.TeamMaxIterations != 3 || narrowed.TeamMaxBudgetPerSessionMicros != 5000 {
		t.Fatalf("narrowed limits = (%d, %d, %d), want (10, 3, 5000)",
			narrowed.TeamMCPRPMLimit, narrowed.TeamMaxIterations, narrowed.TeamMaxBudgetPerSessionMicros)
	}
}

func TestDelegatedCallerNarrowing_AllDimensionsAndProjectCeiling(t *testing.T) {
	ctx := context.Background()
	repo := storage.NewMemoryRepository()
	if err := repo.CreateOrganization(ctx, &domain.Organization{ID: "org_1", Name: "Org 1", IsActive: true}); err != nil {
		t.Fatalf("create org: %v", err)
	}
	if err := repo.CreateTeam(ctx, &domain.Team{
		ID:                        "team_target",
		OrgID:                     "org_1",
		Name:                      "Restricted Team",
		IsActive:                  true,
		AllowedMCPServers:         []string{"srv-a", "srv-b"},
		AllowedMCPTools:           []string{"srv-a:read_*"},
		AllowedMCPToolsets:        []string{"ts-read"},
		AllowedDeployments:        []string{"dep-west-1"},
		AllowedA2AAgents:          []string{"agent-a", "agent-b"},
		AllowedClientApps:         []string{"app-a"},
		MCPRPMLimit:               10,
		MaxIterations:             3,
		MaxBudgetPerSessionMicros: 5000,
	}); err != nil {
		t.Fatalf("create team: %v", err)
	}

	caller := &domain.IdentityContext{
		OrgID:                         "org_1",
		VirtualKeyID:                  "vk_1",
		Role:                          domain.RoleOrgAdmin,
		CanImpersonate:                true,
		KeyAllowedMCPServers:          nil,
		ProjectAllowedMCPServers:      []string{"srv-a"},
		TeamAllowedMCPServers:         nil,
		DynamicAllowedMCPServers:      []string{"srv-b"},
		KeyAllowedMCPTools:            []string{"srv-a:*", "srv-b:*"},
		DynamicAllowedMCPTools:        []string{"srv-a:write_secret"},
		KeyAllowedMCPToolsets:         []string{"ts-read", "ts-write"},
		KeyAllowedDeployments:         []string{"dep-west-1", "dep-east-1"},
		KeyAllowedA2AAgents:           nil,
		ProjectAllowedA2AAgents:       []string{"agent-a"},
		DynamicAllowedA2AAgents:       []string{"agent-b"},
		KeyAllowedClientApps:          []string{"app-a", "app-b"},
		TeamMCPRPMLimit:               50,
		TeamMaxIterations:             10,
		TeamMaxBudgetPerSessionMicros: 50000,
	}

	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", nil)
	req.Header.Set(auth.HeaderDelegatedTeamID, "team_target")

	narrowed, err := auth.ApplyDelegatedCallerNarrowing(ctx, repo, caller, req)
	if err != nil {
		t.Fatalf("ApplyDelegatedCallerNarrowing: %v", err)
	}

	rbac := auth.NewRBACEngine(repo)
	assertDelegatedProjectCeiling(t, rbac, narrowed)
	assertDelegatedTeamDimensions(t, rbac, narrowed)
}

func TestCheckAllowlist3StateHierarchy_ParentDenyAllOverridesDynamicGrants(t *testing.T) {
	if domain.CheckAllowlist3StateHierarchy("srv-1", []string{"srv-1"}, nil, nil, []string{}, nil) {
		t.Fatal("expected Project explicit [] DenyAll to block dynamic grant")
	}
	if domain.CheckAllowlist3StateHierarchy("srv-1", []string{"srv-1"}, nil, nil, nil, []string{}) {
		t.Fatal("expected Team explicit [] DenyAll to block dynamic grant")
	}
	if !domain.CheckAllowlist3StateHierarchy("srv-2", []string{"srv-2"}, nil, nil, []string{"srv-1"}, nil) {
		t.Fatal("expected non-empty Project allowlist to still permit additive dynamic grant")
	}
}
