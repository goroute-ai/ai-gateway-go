package auth

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

func newTestSSOProvider(t *testing.T, cfg SSOProviderConfig) (*SSOProviderManager, *SSOProvider) {
	t.Helper()
	if cfg.ID == "" {
		cfg.ID = "okta"
	}
	if cfg.Type == "" {
		cfg.Type = "oidc"
	}
	if cfg.Issuer == "" {
		cfg.Issuer = "https://idp.example.com"
	}
	if cfg.ClientID == "" {
		cfg.ClientID = "cid-test"
	}
	if cfg.ClientSecret == "" {
		cfg.ClientSecret = "synthetic-client-secret"
	}
	mgr, err := NewSSOProviderManager([]SSOProviderConfig{cfg}, nil)
	if err != nil {
		t.Fatalf("NewSSOProviderManager failed: %v", err)
	}
	p, ok := mgr.GetProvider(cfg.ID)
	if !ok {
		t.Fatalf("expected provider %q", cfg.ID)
	}
	return mgr, p
}

func TestSSOServiceResolveOrProvisionAndRoleSync(t *testing.T) {
	ctx := context.Background()
	repo := storage.NewMemoryRepository()
	if err := repo.CreateOrganization(ctx, &domain.Organization{ID: "org_1", Name: "Org 1", Slug: "org-1", IsActive: true}); err != nil {
		t.Fatalf("CreateOrganization failed: %v", err)
	}
	if err := repo.CreateTeam(ctx, &domain.Team{ID: "team_eng", OrgID: "org_1", Name: "Eng", IsActive: true}); err != nil {
		t.Fatalf("CreateTeam failed: %v", err)
	}

	mgr, provider := newTestSSOProvider(t, SSOProviderConfig{
		DefaultOrgID:     "org_1",
		DefaultTeamID:    "team_eng",
		DefaultRole:      string(domain.RoleDeveloper),
		AutoRegister:     true,
		SyncRolesOnLogin: true,
		GroupRoleMappings: []GroupRoleMappingRule{
			{Group: "admins", Role: string(domain.RoleOrgAdmin)},
		},
	})

	caps := storage.ResolveCapabilities(repo)
	var syncedActions []string
	svc := NewSSOService(SSOServiceDeps{
		Store:    repo,
		OIDCUser: caps.OIDCUser,
		SSOMgr:   mgr,
		Cfg: SSOServiceConfig{
			DefaultOrgID:         "org_1",
			JITRequireMembership: true,
		},
		AuditDiff: func(_ context.Context, _, action, _, _ string, _ map[string]any, _, _ any) {
			syncedActions = append(syncedActions, action)
		},
	})

	claims := &SSOIDTokenClaims{
		Issuer:      "https://idp.example.com",
		Subject:     "sub-jit-1",
		Email:       "alice@example.com",
		DisplayName: "Alice",
	}
	user, err := svc.ResolveOrProvisionSSOUser(ctx, provider, claims)
	if err != nil {
		t.Fatalf("JIT provision failed: %v", err)
	}
	if user.OrgID != "org_1" || user.TeamID != "team_eng" || user.Role != domain.RoleDeveloper {
		t.Fatalf("unexpected provisioned user: %+v", user)
	}

	// Second login with admin group should sync role and emit audit diff.
	claims.Groups = []string{"admins"}
	updated, err := svc.ResolveOrProvisionSSOUser(ctx, provider, claims)
	if err != nil {
		t.Fatalf("role sync failed: %v", err)
	}
	if updated.Role != domain.RoleOrgAdmin {
		t.Fatalf("expected synced RoleOrgAdmin, got %q", updated.Role)
	}
	if len(syncedActions) != 1 || syncedActions[0] != "sso.role_synced" {
		t.Fatalf("expected sso.role_synced audit, got %v", syncedActions)
	}

	// SCIM deprovisioned user must be denied.
	updated.SCIMActive = false
	if err := repo.UpdateUser(ctx, updated); err != nil {
		t.Fatalf("UpdateUser failed: %v", err)
	}
	if _, err := svc.ResolveOrProvisionSSOUser(ctx, provider, claims); err == nil {
		t.Fatalf("expected scim_deprovisioned error")
	} else if gwErr, ok := errors.AsType[*domain.GatewayError](err); !ok || gwErr.Code != "scim_deprovisioned" {
		t.Fatalf("expected scim_deprovisioned, got %v", err)
	}
}

func TestSSOServiceCLILoginStartCompleteAndPoll(t *testing.T) {
	ctx := context.Background()
	repo := storage.NewMemoryRepository()
	if err := repo.CreateOrganization(ctx, &domain.Organization{ID: "org_default", Name: "Default", Slug: "default", IsActive: true}); err != nil {
		t.Fatalf("CreateOrganization failed: %v", err)
	}
	vault, err := NewVault("sso-cli-test-master-secret-32byt")
	if err != nil {
		t.Fatalf("NewVault failed: %v", err)
	}
	authSvc := NewService(repo, nil, "sk-goroute-", time.Minute, time.Minute)
	cliStore := NewCLILoginStore(nil, vault)
	cliStore.SetPollInterval(time.Millisecond)

	svc := NewSSOService(SSOServiceDeps{
		Store:    repo,
		AuthSvc:  authSvc,
		CLILogin: cliStore,
		Cfg:      SSOServiceConfig{DefaultOrgID: "org_default"},
	})

	started, err := svc.StartCLILogin(ctx, "", "https://gw.example.com")
	if err != nil {
		t.Fatalf("StartCLILogin failed: %v", err)
	}

	op := &domain.OperatorContext{
		ActorID: "admin_1",
		Role:    domain.OperatorRolePlatformAdmin,
		OrgID:   "org_default",
	}

	// Wrong user code must fail with 403.
	if _, err := svc.CompleteCLILogin(ctx, op, started.LoginID, CLICompleteInput{UserCode: "WRONG-CODE"}); err == nil {
		t.Fatalf("expected invalid_user_code error")
	} else if gwErr, ok := errors.AsType[*domain.GatewayError](err); !ok || gwErr.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 invalid_user_code, got %v", err)
	}

	completed, err := svc.CompleteCLILogin(ctx, op, started.LoginID, CLICompleteInput{UserCode: started.UserCode})
	if err != nil {
		t.Fatalf("CompleteCLILogin failed: %v", err)
	}
	if completed.KeyID == "" {
		t.Fatalf("expected minted key ID")
	}

	polled, err := svc.PollCLILogin(ctx, started.LoginID)
	if err != nil {
		t.Fatalf("PollCLILogin failed: %v", err)
	}
	if polled.Status != CLILoginStatusCompleted || polled.APIKey == "" {
		t.Fatalf("unexpected poll result: %+v", polled)
	}
}

func TestValidateSafeRedirectAfter(t *testing.T) {
	if _, err := ValidateSafeRedirectAfter("https://evil.example.com"); err == nil {
		t.Fatalf("expected scheme redirect to be rejected")
	}
	if _, err := ValidateSafeRedirectAfter("//evil.example.com"); err == nil {
		t.Fatalf("expected protocol-relative redirect to be rejected")
	}
	got, err := ValidateSafeRedirectAfter("/ui/dashboard?tab=keys")
	if err != nil || got != "/ui/dashboard?tab=keys" {
		t.Fatalf("expected safe relative path, got %q err=%v", got, err)
	}
}
