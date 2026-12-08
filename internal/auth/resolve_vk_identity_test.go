package auth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

type vkIdentityTestRepo struct {
	*storage.MemoryRepository
	getOrg            func(ctx context.Context, id string) (*domain.Organization, error)
	getProject        func(ctx context.Context, id string) (*domain.Project, error)
	getTeam           func(ctx context.Context, id string) (*domain.Team, error)
	getUser           func(ctx context.Context, id string) (*domain.User, error)
	getTeamMembership func(ctx context.Context, teamID, userID string) (*domain.TeamMembership, error)
}

func (r *vkIdentityTestRepo) GetOrganization(ctx context.Context, id string) (*domain.Organization, error) {
	if r.getOrg != nil {
		return r.getOrg(ctx, id)
	}
	return r.MemoryRepository.GetOrganization(ctx, id)
}

func (r *vkIdentityTestRepo) GetProject(ctx context.Context, id string) (*domain.Project, error) {
	if r.getProject != nil {
		return r.getProject(ctx, id)
	}
	return r.MemoryRepository.GetProject(ctx, id)
}

func (r *vkIdentityTestRepo) GetTeam(ctx context.Context, id string) (*domain.Team, error) {
	if r.getTeam != nil {
		return r.getTeam(ctx, id)
	}
	return r.MemoryRepository.GetTeam(ctx, id)
}

func (r *vkIdentityTestRepo) GetUser(ctx context.Context, id string) (*domain.User, error) {
	if r.getUser != nil {
		return r.getUser(ctx, id)
	}
	return r.MemoryRepository.GetUser(ctx, id)
}

func (r *vkIdentityTestRepo) GetTeamMembership(ctx context.Context, teamID, userID string) (*domain.TeamMembership, error) {
	if r.getTeamMembership != nil {
		return r.getTeamMembership(ctx, teamID, userID)
	}
	return r.MemoryRepository.GetTeamMembership(ctx, teamID, userID)
}

func assertGatewayError(t *testing.T, err error, wantStatus int, wantType domain.ErrorType, wantCode string, wantRetryable bool) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error %d %s, got nil", wantStatus, wantCode)
	}
	gwErr, ok := errors.AsType[*domain.GatewayError](err)
	if !ok {
		t.Fatalf("expected *domain.GatewayError, got %T (%v)", err, err)
	}
	if gwErr.StatusCode != wantStatus {
		t.Errorf("status = %d, want %d (code=%q msg=%q)", gwErr.StatusCode, wantStatus, gwErr.Code, gwErr.Message)
	}
	if gwErr.Type != wantType {
		t.Errorf("type = %q, want %q", gwErr.Type, wantType)
	}
	if gwErr.Code != wantCode {
		t.Errorf("code = %q, want %q", gwErr.Code, wantCode)
	}
	if gwErr.Retryable != wantRetryable {
		t.Errorf("retryable = %v, want %v", gwErr.Retryable, wantRetryable)
	}
}

func TestResolveVirtualKeyIdentity_OrganizationErrors(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name          string
		getOrg        func(ctx context.Context, id string) (*domain.Organization, error)
		wantStatus    int
		wantType      domain.ErrorType
		wantCode      string
		wantRetryable bool
	}{
		{
			name: "not_found_returns_403_organization_inactive",
			getOrg: func(_ context.Context, _ string) (*domain.Organization, error) {
				return nil, storage.ErrNotFound
			},
			wantStatus:    http.StatusForbidden,
			wantType:      domain.ErrorTypePermission,
			wantCode:      "organization_inactive",
			wantRetryable: false,
		},
		{
			name: "wrapped_not_found_returns_403_organization_inactive",
			getOrg: func(_ context.Context, _ string) (*domain.Organization, error) {
				return nil, fmt.Errorf("lookup org: %w", storage.ErrNotFound)
			},
			wantStatus:    http.StatusForbidden,
			wantType:      domain.ErrorTypePermission,
			wantCode:      "organization_inactive",
			wantRetryable: false,
		},
		{
			name: "nil_org_with_nil_error_returns_403_organization_inactive",
			getOrg: func(_ context.Context, _ string) (*domain.Organization, error) {
				return nil, nil
			},
			wantStatus:    http.StatusForbidden,
			wantType:      domain.ErrorTypePermission,
			wantCode:      "organization_inactive",
			wantRetryable: false,
		},
		{
			name: "inactive_org_returns_403_organization_inactive",
			getOrg: func(_ context.Context, id string) (*domain.Organization, error) {
				return &domain.Organization{ID: id, Name: "Inactive", Slug: "inactive", IsActive: false}, nil
			},
			wantStatus:    http.StatusForbidden,
			wantType:      domain.ErrorTypePermission,
			wantCode:      "organization_inactive",
			wantRetryable: false,
		},
		{
			name: "transient_db_error_returns_503_organization_policy_unavailable",
			getOrg: func(_ context.Context, _ string) (*domain.Organization, error) {
				return nil, errors.New("connection reset by peer")
			},
			wantStatus:    http.StatusServiceUnavailable,
			wantType:      domain.ErrorTypeServer,
			wantCode:      "organization_policy_unavailable",
			wantRetryable: true,
		},
		{
			name: "context_deadline_exceeded_returns_503_organization_policy_unavailable",
			getOrg: func(_ context.Context, _ string) (*domain.Organization, error) {
				return nil, context.DeadlineExceeded
			},
			wantStatus:    http.StatusServiceUnavailable,
			wantType:      domain.ErrorTypeServer,
			wantCode:      "organization_policy_unavailable",
			wantRetryable: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx := t.Context()
			mem := storage.NewMemoryRepository()
			vk := &domain.VirtualKey{
				ID:        "vk-org-test",
				OrgID:     "org-test",
				Name:      "org-test-key",
				KeyPrefix: "vk-test",
				KeyHash:   HashKey("synthetic-key-org-test"),
				IsActive:  true,
			}
			if err := mem.CreateVirtualKey(ctx, vk); err != nil {
				t.Fatalf("create virtual key: %v", err)
			}

			repo := &vkIdentityTestRepo{
				MemoryRepository: mem,
				getOrg:           tc.getOrg,
			}
			svc := NewService(repo, nil, "test-admin-key", time.Minute, time.Minute)

			_, err := svc.resolveVirtualKeyIdentity(ctx, vk)
			assertGatewayError(t, err, tc.wantStatus, tc.wantType, tc.wantCode, tc.wantRetryable)

			_, err = svc.AuthenticateVirtualKeyByID(ctx, vk.ID)
			assertGatewayError(t, err, tc.wantStatus, tc.wantType, tc.wantCode, tc.wantRetryable)
		})
	}
}

func TestResolveVirtualKeyIdentity_TriStateAllowlistsAndCloneIsolation(t *testing.T) {
	t.Parallel()

	t.Run("nil_allowlists_remain_nil_inherit", func(t *testing.T) {
		t.Parallel()
		ctx := t.Context()
		org := &domain.Organization{ID: "org-tri-nil", Name: "Org", Slug: "org-tri-nil", IsActive: true}
		team := &domain.Team{
			ID:                "team-tri-nil",
			OrgID:             org.ID,
			Name:              "Team",
			IsActive:          true,
			AllowedModels:     nil,
			AllowedClientApps: nil,
		}
		proj := &domain.Project{
			ID:            "proj-tri-nil",
			OrgID:         org.ID,
			TeamID:        team.ID,
			Name:          "Proj",
			IsActive:      true,
			AllowedModels: nil,
		}
		user := &domain.User{
			ID:         "usr-tri-nil",
			OrgID:      org.ID,
			Email:      "nil@example.com",
			Role:       domain.RoleDeveloper,
			IsActive:   true,
			SCIMActive: true,
		}
		membership := &domain.TeamMembership{
			OrgID:         org.ID,
			TeamID:        team.ID,
			UserID:        user.ID,
			AllowedModels: nil,
		}

		repo := &vkIdentityTestRepo{
			MemoryRepository: storage.NewMemoryRepository(),
			getOrg:           func(_ context.Context, _ string) (*domain.Organization, error) { return org, nil },
			getProject:       func(_ context.Context, _ string) (*domain.Project, error) { return proj, nil },
			getTeam:          func(_ context.Context, _ string) (*domain.Team, error) { return team, nil },
			getUser:          func(_ context.Context, _ string) (*domain.User, error) { return user, nil },
			getTeamMembership: func(_ context.Context, _, _ string) (*domain.TeamMembership, error) {
				return membership, nil
			},
		}
		svc := NewService(repo, nil, "test-admin-key", time.Minute, time.Minute)
		vk := &domain.VirtualKey{
			ID:               "vk-tri-nil",
			OrgID:            org.ID,
			TeamID:           team.ID,
			ProjectID:        proj.ID,
			UserID:           user.ID,
			AllowedModels:    nil,
			AllowedEndpoints: nil,
			IsActive:         true,
		}

		idCtx, err := svc.resolveVirtualKeyIdentity(ctx, vk)
		if err != nil {
			t.Fatalf("resolveVirtualKeyIdentity: %v", err)
		}
		if idCtx.KeyAllowedModels != nil {
			t.Errorf("KeyAllowedModels = %#v, want nil (Inherit)", idCtx.KeyAllowedModels)
		}
		if idCtx.AllowedEndpoints != nil {
			t.Errorf("AllowedEndpoints = %#v, want nil (Inherit)", idCtx.AllowedEndpoints)
		}
		if idCtx.TeamAllowedModels != nil {
			t.Errorf("TeamAllowedModels = %#v, want nil (Inherit)", idCtx.TeamAllowedModels)
		}
		if idCtx.ProjectAllowedModels != nil {
			t.Errorf("ProjectAllowedModels = %#v, want nil (Inherit)", idCtx.ProjectAllowedModels)
		}
		if idCtx.TeamMemberAllowedModels != nil {
			t.Errorf("TeamMemberAllowedModels = %#v, want nil (Inherit)", idCtx.TeamMemberAllowedModels)
		}
	})

	t.Run("empty_non_nil_allowlists_remain_non_nil_deny_all", func(t *testing.T) {
		t.Parallel()
		ctx := t.Context()
		org := &domain.Organization{ID: "org-tri-empty", Name: "Org", Slug: "org-tri-empty", IsActive: true}
		team := &domain.Team{
			ID:            "team-tri-empty",
			OrgID:         org.ID,
			Name:          "Team",
			IsActive:      true,
			AllowedModels: []string{},
		}
		proj := &domain.Project{
			ID:            "proj-tri-empty",
			OrgID:         org.ID,
			TeamID:        team.ID,
			Name:          "Proj",
			IsActive:      true,
			AllowedModels: []string{},
		}
		user := &domain.User{
			ID:         "usr-tri-empty",
			OrgID:      org.ID,
			Email:      "empty@example.com",
			Role:       domain.RoleDeveloper,
			IsActive:   true,
			SCIMActive: true,
		}
		membership := &domain.TeamMembership{
			OrgID:         org.ID,
			TeamID:        team.ID,
			UserID:        user.ID,
			AllowedModels: []string{},
		}

		repo := &vkIdentityTestRepo{
			MemoryRepository: storage.NewMemoryRepository(),
			getOrg:           func(_ context.Context, _ string) (*domain.Organization, error) { return org, nil },
			getProject:       func(_ context.Context, _ string) (*domain.Project, error) { return proj, nil },
			getTeam:          func(_ context.Context, _ string) (*domain.Team, error) { return team, nil },
			getUser:          func(_ context.Context, _ string) (*domain.User, error) { return user, nil },
			getTeamMembership: func(_ context.Context, _, _ string) (*domain.TeamMembership, error) {
				return membership, nil
			},
		}
		svc := NewService(repo, nil, "test-admin-key", time.Minute, time.Minute)
		vk := &domain.VirtualKey{
			ID:               "vk-tri-empty",
			OrgID:            org.ID,
			TeamID:           team.ID,
			ProjectID:        proj.ID,
			UserID:           user.ID,
			AllowedModels:    []string{},
			AllowedEndpoints: []string{},
			IsActive:         true,
		}

		idCtx, err := svc.resolveVirtualKeyIdentity(ctx, vk)
		if err != nil {
			t.Fatalf("resolveVirtualKeyIdentity: %v", err)
		}
		assertEmptyNonNil := func(name string, got []string) {
			t.Helper()
			if got == nil || len(got) != 0 {
				t.Errorf("%s = %#v, want non-nil empty slice (Deny All)", name, got)
			}
		}
		assertEmptyNonNil("KeyAllowedModels", idCtx.KeyAllowedModels)
		assertEmptyNonNil("AllowedEndpoints", idCtx.AllowedEndpoints)
		assertEmptyNonNil("TeamAllowedModels", idCtx.TeamAllowedModels)
		assertEmptyNonNil("ProjectAllowedModels", idCtx.ProjectAllowedModels)
		assertEmptyNonNil("TeamMemberAllowedModels", idCtx.TeamMemberAllowedModels)
	})

	t.Run("non_empty_allowlists_are_cloned_without_aliasing", func(t *testing.T) {
		t.Parallel()
		ctx := t.Context()
		org := &domain.Organization{ID: "org-tri-clone", Name: "Org", Slug: "org-tri-clone", IsActive: true}
		team := &domain.Team{
			ID:            "team-tri-clone",
			OrgID:         org.ID,
			Name:          "Team",
			IsActive:      true,
			AllowedModels: []string{"gpt-4o", "claude-3-7-sonnet"},
		}
		proj := &domain.Project{
			ID:            "proj-tri-clone",
			OrgID:         org.ID,
			TeamID:        team.ID,
			Name:          "Proj",
			IsActive:      true,
			AllowedModels: []string{"gpt-4o"},
		}
		user := &domain.User{
			ID:         "usr-tri-clone",
			OrgID:      org.ID,
			Email:      "clone@example.com",
			Role:       domain.RoleDeveloper,
			IsActive:   true,
			SCIMActive: true,
		}
		membership := &domain.TeamMembership{
			OrgID:         org.ID,
			TeamID:        team.ID,
			UserID:        user.ID,
			AllowedModels: []string{"gpt-4o"},
		}

		repo := &vkIdentityTestRepo{
			MemoryRepository: storage.NewMemoryRepository(),
			getOrg:           func(_ context.Context, _ string) (*domain.Organization, error) { return org, nil },
			getProject:       func(_ context.Context, _ string) (*domain.Project, error) { return proj, nil },
			getTeam:          func(_ context.Context, _ string) (*domain.Team, error) { return team, nil },
			getUser:          func(_ context.Context, _ string) (*domain.User, error) { return user, nil },
			getTeamMembership: func(_ context.Context, _, _ string) (*domain.TeamMembership, error) {
				return membership, nil
			},
		}
		svc := NewService(repo, nil, "test-admin-key", time.Minute, time.Minute)
		vk := &domain.VirtualKey{
			ID:               "vk-tri-clone",
			OrgID:            org.ID,
			TeamID:           team.ID,
			ProjectID:        proj.ID,
			UserID:           user.ID,
			AllowedModels:    []string{"gpt-4o"},
			AllowedEndpoints: []string{"/v1/chat/completions"},
			IsActive:         true,
		}

		idCtx, err := svc.resolveVirtualKeyIdentity(ctx, vk)
		if err != nil {
			t.Fatalf("resolveVirtualKeyIdentity: %v", err)
		}

		// Mutate every resolved allowlist slice and verify stored entities are untouched.
		idCtx.KeyAllowedModels[0] = "mutated-key-model"
		idCtx.AllowedEndpoints[0] = "/mutated"
		idCtx.TeamAllowedModels[0] = "mutated-team-model"
		idCtx.ProjectAllowedModels[0] = "mutated-proj-model"
		idCtx.TeamMemberAllowedModels[0] = "mutated-member-model"

		if !slices.Equal(vk.AllowedModels, []string{"gpt-4o"}) {
			t.Errorf("vk.AllowedModels was aliased and mutated: %#v", vk.AllowedModels)
		}
		if !slices.Equal(vk.AllowedEndpoints, []string{"/v1/chat/completions"}) {
			t.Errorf("vk.AllowedEndpoints was aliased and mutated: %#v", vk.AllowedEndpoints)
		}
		if !slices.Equal(team.AllowedModels, []string{"gpt-4o", "claude-3-7-sonnet"}) {
			t.Errorf("team.AllowedModels was aliased and mutated: %#v", team.AllowedModels)
		}
		if !slices.Equal(proj.AllowedModels, []string{"gpt-4o"}) {
			t.Errorf("proj.AllowedModels was aliased and mutated: %#v", proj.AllowedModels)
		}
		if !slices.Equal(membership.AllowedModels, []string{"gpt-4o"}) {
			t.Errorf("membership.AllowedModels was aliased and mutated: %#v", membership.AllowedModels)
		}
	})
}

func mustNoErr(t *testing.T, op string, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("%s: %v", op, err)
	}
}

func seedFullPolicyResolutionFixture(t *testing.T, ctx context.Context, rotAt time.Time) (*storage.MemoryRepository, string) {
	t.Helper()
	mem := storage.NewMemoryRepository()
	mustNoErr(t, "create org", mem.CreateOrganization(ctx, &domain.Organization{
		ID:                    "org-happy",
		Name:                  "Happy Org",
		Slug:                  "happy-org",
		RPMLimit:              1000,
		TPMLimit:              500000,
		MaxBudgetMicros:       50_000_000,
		SpentMicros:           1_250_000,
		SoftBudgetMicros:      40_000_000,
		MaxConcurrentRequests: 25,
		IsActive:              true,
	}))
	mustNoErr(t, "create team", mem.CreateTeam(ctx, &domain.Team{
		ID:                "team-happy",
		OrgID:             "org-happy",
		Name:              "Platform",
		AllowedModels:     []string{"gpt-4o", "claude-3-7-sonnet"},
		AllowedMCPServers: []string{"mcp-docs"},
		RPMLimit:          200,
		TPMLimit:          100000,
		MaxBudgetMicros:   10_000_000,
		SpentMicros:       500_000,
		IsActive:          true,
	}))
	mustNoErr(t, "create project", mem.CreateProject(ctx, &domain.Project{
		ID:                       "proj-happy",
		OrgID:                    "org-happy",
		TeamID:                   "team-happy",
		Name:                     "Search",
		AllowedModels:            []string{"gpt-4o"},
		MaxBudgetMicros:          5_000_000,
		SpentMicros:              250_000,
		RPMLimit:                 100,
		TPMLimit:                 50000,
		EnforceProjectModelQuota: true,
		IsActive:                 true,
	}))
	mustNoErr(t, "create user", mem.CreateUser(ctx, &domain.User{
		ID:              "usr-happy",
		OrgID:           "org-happy",
		TeamID:          "team-happy",
		Email:           "happy@example.com",
		Role:            domain.RoleDeveloper,
		RPMLimit:        50,
		TPMLimit:        25000,
		MaxBudgetMicros: 2_000_000,
		SpentMicros:     100_000,
		IsActive:        true,
		SCIMActive:      true,
	}))
	mustNoErr(t, "upsert team membership", mem.UpsertTeamMembership(ctx, &domain.TeamMembership{
		OrgID:           "org-happy",
		TeamID:          "team-happy",
		UserID:          "usr-happy",
		Role:            domain.RoleDeveloper,
		AllowedModels:   []string{"gpt-4o"},
		MaxBudgetMicros: 1_500_000,
		SpentMicros:     75_000,
		RPMLimit:        30,
		TPMLimit:        15000,
	}))
	mustNoErr(t, "create virtual key", mem.CreateVirtualKey(ctx, &domain.VirtualKey{
		ID:                  "vk-happy",
		OrgID:               "org-happy",
		TeamID:              "", // Inferred from project.
		ProjectID:           "proj-happy",
		UserID:              "usr-happy",
		Name:                "happy-key",
		KeyPrefix:           "vk-happy",
		KeyHash:             HashKey("synthetic-key-happy-path"),
		Role:                domain.RoleDeveloper,
		KeyType:             domain.KeyTypeDefault,
		RotationIntervalSec: 86400,
		KeyRotationAt:       &rotAt,
		AllowedModels:       []string{"gpt-4o"},
		AllowedEndpoints:    []string{"/v1/chat/completions"},
		RPMLimit:            20,
		TPMLimit:            10000,
		MaxBudgetMicros:     1_000_000,
		SpentMicros:         50_000,
		IsActive:            true,
	}))
	return mem, "vk-happy"
}

func assertEqual[T comparable](t *testing.T, name string, got, want T) {
	t.Helper()
	if got != want {
		t.Errorf("%s = %v, want %v", name, got, want)
	}
}

func assertFullPolicyIdentity(t *testing.T, idCtx *domain.IdentityContext, rotAt time.Time) {
	t.Helper()
	assertEqual(t, "OrgID", idCtx.OrgID, "org-happy")
	assertEqual(t, "OrgMaxBudgetMicros", idCtx.OrgMaxBudgetMicros, int64(50_000_000))
	assertEqual(t, "OrgRPMLimit", idCtx.OrgRPMLimit, 1000)
	assertEqual(t, "TeamID", idCtx.TeamID, "team-happy")
	assertEqual(t, "ProjectID", idCtx.ProjectID, "proj-happy")
	assertEqual(t, "ProjectEnforceModelQuota", idCtx.ProjectEnforceModelQuota, true)
	assertEqual(t, "ProjectMaxBudgetMicros", idCtx.ProjectMaxBudgetMicros, int64(5_000_000))
	assertEqual(t, "TeamMaxBudgetMicros", idCtx.TeamMaxBudgetMicros, int64(10_000_000))
	assertEqual(t, "SCIMActive", idCtx.SCIMActive, true)
	assertEqual(t, "UserMaxBudgetMicros", idCtx.UserMaxBudgetMicros, int64(2_000_000))
	assertEqual(t, "UserRPMLimit", idCtx.UserRPMLimit, 50)
	assertEqual(t, "TeamMemberMaxBudgetMicros", idCtx.TeamMemberMaxBudgetMicros, int64(1_500_000))
	assertEqual(t, "TeamMemberRPMLimit", idCtx.TeamMemberRPMLimit, 30)
	if !slices.Equal(idCtx.TeamAllowedModels, []string{"gpt-4o", "claude-3-7-sonnet"}) {
		t.Errorf("TeamAllowedModels = %#v, want [gpt-4o claude-3-7-sonnet]", idCtx.TeamAllowedModels)
	}
	if !slices.Equal(idCtx.TeamMemberAllowedModels, []string{"gpt-4o"}) {
		t.Errorf("TeamMemberAllowedModels = %#v, want [gpt-4o]", idCtx.TeamMemberAllowedModels)
	}
	if idCtx.KeyRotationAt == nil || idCtx.KeyRotationAt.Location() != time.UTC || !idCtx.KeyRotationAt.Equal(rotAt) {
		t.Errorf("KeyRotationAt = %v, want UTC equivalent of %v", idCtx.KeyRotationAt, rotAt)
	}
}

func TestResolveVirtualKeyIdentity_FullPolicyResolutionHappyPath(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	rotLoc := time.FixedZone("UTC+5", 5*3600)
	rotAt := time.Date(2026, 12, 8, 12, 0, 0, 0, rotLoc)
	mem, vkID := seedFullPolicyResolutionFixture(t, ctx, rotAt)

	svc := NewService(mem, nil, "test-admin-key", time.Minute, time.Minute)
	idCtx, err := svc.AuthenticateVirtualKeyByID(ctx, vkID)
	mustNoErr(t, "AuthenticateVirtualKeyByID", err)
	assertFullPolicyIdentity(t, idCtx, rotAt)
}

func TestResolveVirtualKeyIdentity_PolicyFailurePaths(t *testing.T) {
	t.Parallel()

	activeOrg := &domain.Organization{ID: "org-1", Name: "Org 1", Slug: "org-1", IsActive: true}
	activeTeam := &domain.Team{ID: "team-1", OrgID: "org-1", Name: "Team 1", IsActive: true}
	activeProj := &domain.Project{ID: "proj-1", OrgID: "org-1", TeamID: "team-1", Name: "Proj 1", IsActive: true}
	activeUser := &domain.User{ID: "usr-1", OrgID: "org-1", TeamID: "team-1", Email: "u@example.com", Role: domain.RoleDeveloper, IsActive: true, SCIMActive: true}

	cases := []struct {
		name          string
		vk            *domain.VirtualKey
		configureRepo func(r *vkIdentityTestRepo)
		wantErr       bool
		wantStatus    int
		wantType      domain.ErrorType
		wantCode      string
		wantRetryable bool
	}{
		{
			name: "project_not_found",
			vk:   &domain.VirtualKey{ID: "vk-1", OrgID: "org-1", ProjectID: "proj-missing", IsActive: true},
			configureRepo: func(r *vkIdentityTestRepo) {
				r.getProject = func(_ context.Context, _ string) (*domain.Project, error) { return nil, storage.ErrNotFound }
			},
			wantErr:    true,
			wantStatus: http.StatusForbidden,
			wantType:   domain.ErrorTypePermission,
			wantCode:   "project_not_found",
		},
		{
			name: "project_nil_without_error",
			vk:   &domain.VirtualKey{ID: "vk-1", OrgID: "org-1", ProjectID: "proj-nil", IsActive: true},
			configureRepo: func(r *vkIdentityTestRepo) {
				r.getProject = func(_ context.Context, _ string) (*domain.Project, error) { return nil, nil }
			},
			wantErr:    true,
			wantStatus: http.StatusForbidden,
			wantType:   domain.ErrorTypePermission,
			wantCode:   "project_not_found",
		},
		{
			name: "project_transient_error",
			vk:   &domain.VirtualKey{ID: "vk-1", OrgID: "org-1", ProjectID: "proj-1", IsActive: true},
			configureRepo: func(r *vkIdentityTestRepo) {
				r.getProject = func(_ context.Context, _ string) (*domain.Project, error) { return nil, errors.New("db timeout") }
			},
			wantErr:       true,
			wantStatus:    http.StatusServiceUnavailable,
			wantType:      domain.ErrorTypeServer,
			wantCode:      "project_policy_unavailable",
			wantRetryable: true,
		},
		{
			name: "project_org_mismatch",
			vk:   &domain.VirtualKey{ID: "vk-1", OrgID: "org-1", ProjectID: "proj-other", IsActive: true},
			configureRepo: func(r *vkIdentityTestRepo) {
				r.getProject = func(_ context.Context, _ string) (*domain.Project, error) {
					return &domain.Project{ID: "proj-other", OrgID: "org-2", TeamID: "team-1", IsActive: true}, nil
				}
			},
			wantErr:    true,
			wantStatus: http.StatusForbidden,
			wantType:   domain.ErrorTypePermission,
			wantCode:   "project_org_mismatch",
		},
		{
			name: "project_team_mismatch",
			vk:   &domain.VirtualKey{ID: "vk-1", OrgID: "org-1", TeamID: "team-1", ProjectID: "proj-1", IsActive: true},
			configureRepo: func(r *vkIdentityTestRepo) {
				r.getProject = func(_ context.Context, _ string) (*domain.Project, error) {
					return &domain.Project{ID: "proj-1", OrgID: "org-1", TeamID: "team-other", IsActive: true}, nil
				}
			},
			wantErr:    true,
			wantStatus: http.StatusForbidden,
			wantType:   domain.ErrorTypePermission,
			wantCode:   "project_team_mismatch",
		},
		{
			name: "project_inactive",
			vk:   &domain.VirtualKey{ID: "vk-1", OrgID: "org-1", ProjectID: "proj-1", IsActive: true},
			configureRepo: func(r *vkIdentityTestRepo) {
				r.getProject = func(_ context.Context, _ string) (*domain.Project, error) {
					return &domain.Project{ID: "proj-1", OrgID: "org-1", TeamID: "team-1", IsActive: false}, nil
				}
			},
			wantErr:    true,
			wantStatus: http.StatusForbidden,
			wantType:   domain.ErrorTypePermission,
			wantCode:   "project_inactive",
		},
		{
			name: "team_not_found",
			vk:   &domain.VirtualKey{ID: "vk-1", OrgID: "org-1", TeamID: "team-missing", IsActive: true},
			configureRepo: func(r *vkIdentityTestRepo) {
				r.getTeam = func(_ context.Context, _ string) (*domain.Team, error) { return nil, storage.ErrNotFound }
			},
			wantErr:    true,
			wantStatus: http.StatusForbidden,
			wantType:   domain.ErrorTypePermission,
			wantCode:   "team_not_found",
		},
		{
			name: "team_nil_without_error",
			vk:   &domain.VirtualKey{ID: "vk-1", OrgID: "org-1", TeamID: "team-nil", IsActive: true},
			configureRepo: func(r *vkIdentityTestRepo) {
				r.getTeam = func(_ context.Context, _ string) (*domain.Team, error) { return nil, nil }
			},
			wantErr:    true,
			wantStatus: http.StatusForbidden,
			wantType:   domain.ErrorTypePermission,
			wantCode:   "team_not_found",
		},
		{
			name: "team_transient_error",
			vk:   &domain.VirtualKey{ID: "vk-1", OrgID: "org-1", TeamID: "team-1", IsActive: true},
			configureRepo: func(r *vkIdentityTestRepo) {
				r.getTeam = func(_ context.Context, _ string) (*domain.Team, error) { return nil, errors.New("db unavailable") }
			},
			wantErr:       true,
			wantStatus:    http.StatusServiceUnavailable,
			wantType:      domain.ErrorTypeServer,
			wantCode:      "team_policy_unavailable",
			wantRetryable: true,
		},
		{
			name: "team_org_mismatch",
			vk:   &domain.VirtualKey{ID: "vk-1", OrgID: "org-1", TeamID: "team-other", IsActive: true},
			configureRepo: func(r *vkIdentityTestRepo) {
				r.getTeam = func(_ context.Context, _ string) (*domain.Team, error) {
					return &domain.Team{ID: "team-other", OrgID: "org-2", IsActive: true}, nil
				}
			},
			wantErr:    true,
			wantStatus: http.StatusForbidden,
			wantType:   domain.ErrorTypePermission,
			wantCode:   "team_org_mismatch",
		},
		{
			name: "team_inactive",
			vk:   &domain.VirtualKey{ID: "vk-1", OrgID: "org-1", TeamID: "team-1", IsActive: true},
			configureRepo: func(r *vkIdentityTestRepo) {
				r.getTeam = func(_ context.Context, _ string) (*domain.Team, error) {
					return &domain.Team{ID: "team-1", OrgID: "org-1", IsActive: false}, nil
				}
			},
			wantErr:    true,
			wantStatus: http.StatusForbidden,
			wantType:   domain.ErrorTypePermission,
			wantCode:   "team_inactive",
		},
		{
			name: "user_not_found",
			vk:   &domain.VirtualKey{ID: "vk-1", OrgID: "org-1", UserID: "usr-missing", IsActive: true},
			configureRepo: func(r *vkIdentityTestRepo) {
				r.getUser = func(_ context.Context, _ string) (*domain.User, error) { return nil, storage.ErrNotFound }
			},
			wantErr:    true,
			wantStatus: http.StatusForbidden,
			wantType:   domain.ErrorTypePermission,
			wantCode:   "user_not_found",
		},
		{
			name: "user_transient_error",
			vk:   &domain.VirtualKey{ID: "vk-1", OrgID: "org-1", UserID: "usr-1", IsActive: true},
			configureRepo: func(r *vkIdentityTestRepo) {
				r.getUser = func(_ context.Context, _ string) (*domain.User, error) { return nil, errors.New("db unavailable") }
			},
			wantErr:       true,
			wantStatus:    http.StatusServiceUnavailable,
			wantType:      domain.ErrorTypeServer,
			wantCode:      "user_policy_unavailable",
			wantRetryable: true,
		},
		{
			name: "user_inactive",
			vk:   &domain.VirtualKey{ID: "vk-1", OrgID: "org-1", UserID: "usr-1", IsActive: true},
			configureRepo: func(r *vkIdentityTestRepo) {
				r.getUser = func(_ context.Context, _ string) (*domain.User, error) {
					return &domain.User{ID: "usr-1", OrgID: "org-1", IsActive: false, SCIMActive: true}, nil
				}
			},
			wantErr:    true,
			wantStatus: http.StatusForbidden,
			wantType:   domain.ErrorTypePermission,
			wantCode:   "user_inactive",
		},
		{
			name: "user_scim_deprovisioned",
			vk:   &domain.VirtualKey{ID: "vk-1", OrgID: "org-1", UserID: "usr-1", IsActive: true},
			configureRepo: func(r *vkIdentityTestRepo) {
				r.getUser = func(_ context.Context, _ string) (*domain.User, error) {
					return &domain.User{ID: "usr-1", OrgID: "org-1", IsActive: true, SCIMActive: false}, nil
				}
			},
			wantErr:    true,
			wantStatus: http.StatusForbidden,
			wantType:   domain.ErrorTypePermission,
			wantCode:   "scim_deprovisioned",
		},
		{
			name: "team_membership_not_found_succeeds_without_override",
			vk:   &domain.VirtualKey{ID: "vk-1", OrgID: "org-1", TeamID: "team-1", UserID: "usr-1", IsActive: true},
			configureRepo: func(r *vkIdentityTestRepo) {
				r.getTeamMembership = func(_ context.Context, _, _ string) (*domain.TeamMembership, error) {
					return nil, storage.ErrNotFound
				}
			},
			wantErr: false,
		},
		{
			name: "team_membership_transient_error",
			vk:   &domain.VirtualKey{ID: "vk-1", OrgID: "org-1", TeamID: "team-1", UserID: "usr-1", IsActive: true},
			configureRepo: func(r *vkIdentityTestRepo) {
				r.getTeamMembership = func(_ context.Context, _, _ string) (*domain.TeamMembership, error) {
					return nil, errors.New("membership query timeout")
				}
			},
			wantErr:       true,
			wantStatus:    http.StatusServiceUnavailable,
			wantType:      domain.ErrorTypeServer,
			wantCode:      errCodeTeamMembershipUnavailable,
			wantRetryable: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			repo := &vkIdentityTestRepo{
				MemoryRepository: storage.NewMemoryRepository(),
				getOrg:           func(_ context.Context, _ string) (*domain.Organization, error) { return activeOrg, nil },
				getProject:       func(_ context.Context, _ string) (*domain.Project, error) { return activeProj, nil },
				getTeam:          func(_ context.Context, _ string) (*domain.Team, error) { return activeTeam, nil },
				getUser:          func(_ context.Context, _ string) (*domain.User, error) { return activeUser, nil },
			}
			if tc.configureRepo != nil {
				tc.configureRepo(repo)
			}

			svc := NewService(repo, nil, "test-admin-key", time.Minute, time.Minute)
			idCtx, err := svc.resolveVirtualKeyIdentity(t.Context(), tc.vk)
			if tc.wantErr {
				assertGatewayError(t, err, tc.wantStatus, tc.wantType, tc.wantCode, tc.wantRetryable)
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if idCtx.TeamMemberMaxBudgetMicros != 0 || idCtx.TeamMemberAllowedModels != nil {
				t.Errorf("expected zero team member overrides on ErrNotFound, got %+v", idCtx)
			}
		})
	}
}
