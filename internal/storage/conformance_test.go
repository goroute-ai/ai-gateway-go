package storage

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
)

func conformanceKeyHash(seed string) string {
	sum := sha256.Sum256([]byte(seed))
	return hex.EncodeToString(sum[:])
}

func TestRepositoryConformance_Memory(t *testing.T) {
	t.Parallel()
	runRepositoryConformance(t, func(t *testing.T) Repository {
		t.Helper()
		return NewMemoryRepository()
	})
}

func TestRepositoryConformance_Postgres(t *testing.T) {
	dsn := os.Getenv("GATEWAY_POSTGRES_DSN")
	if dsn == "" {
		if os.Getenv("GATEWAY_REQUIRE_LIVE_DEPS") == "1" {
			t.Fatal("GATEWAY_REQUIRE_LIVE_DEPS=1 set, but GATEWAY_POSTGRES_DSN is empty")
		}
		t.Skip("skipping Postgres conformance suite: GATEWAY_POSTGRES_DSN is not set")
	}

	ctx := t.Context()
	pool, err := NewPostgresPool(ctx, dsn)
	if err != nil {
		if os.Getenv("GATEWAY_REQUIRE_LIVE_DEPS") == "1" {
			t.Fatalf("GATEWAY_REQUIRE_LIVE_DEPS=1 set, but PostgreSQL unreachable: %v", err)
		}
		t.Skipf("skipping Postgres conformance suite: %v", err)
	}
	t.Cleanup(pool.Close)

	runRepositoryConformance(t, func(t *testing.T) Repository {
		t.Helper()
		_, err := pool.Exec(t.Context(), `DROP SCHEMA public CASCADE; CREATE SCHEMA public;`)
		mustNoErr(t, err, "reset schema")
		mustNoErr(t, RunMigrationsDir(t.Context(), pool, filepath.Join("..", "..", "migrations")), "run migrations")
		repo, err := NewPostgresRepository(t.Context(), pool)
		mustNoErr(t, err, "new postgres repository")
		return repo
	})
}

func runRepositoryConformance(t *testing.T, newRepo func(t *testing.T) Repository) {
	t.Helper()

	t.Run("identity_crud", func(t *testing.T) {
		runIdentityCRUDConformance(t, newRepo(t))
	})
	t.Run("tenant_isolation", func(t *testing.T) {
		runTenantIsolationConformance(t, newRepo(t))
	})
	t.Run("tristate_allowlists", func(t *testing.T) {
		runTriStateAllowlistConformance(t, newRepo(t))
	})
	t.Run("routing_lifecycle", func(t *testing.T) {
		runRoutingConformance(t, newRepo(t))
	})
	t.Run("spend_and_audit_outbox", func(t *testing.T) {
		runSpendAndAuditOutboxConformance(t, newRepo(t))
	})
}

func mustNoErr(t *testing.T, err error, op string) {
	t.Helper()
	if err != nil {
		t.Fatalf("%s: %v", op, err)
	}
}

func mustNotFound(t *testing.T, err error, op string) {
	t.Helper()
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("%s: got %v, want ErrNotFound", op, err)
	}
}

func assertTriStateInherit(t *testing.T, got []string, field string) {
	t.Helper()
	if got != nil {
		t.Fatalf("%s = %#v, want nil (Inherit)", field, got)
	}
}

func assertTriStateDenyAll(t *testing.T, got []string, field string) {
	t.Helper()
	if got == nil || len(got) != 0 {
		t.Fatalf("%s = %#v, want non-nil empty slice (Deny All)", field, got)
	}
}

func runIdentityCRUDConformance(t *testing.T, repo Repository) {
	t.Helper()
	ctx := t.Context()

	mustNoErr(t, repo.Ping(ctx), "Ping")

	org := &domain.Organization{
		Name:            "Conformance Org",
		Slug:            "conformance-org",
		MaxBudgetMicros: 5_000_000,
		IsActive:        true,
	}
	mustNoErr(t, repo.CreateOrganization(ctx, org), "CreateOrganization")
	if org.ID == "" {
		t.Fatal("expected CreateOrganization to assign ID")
	}
	gotOrg, err := repo.GetOrganization(ctx, org.ID)
	mustNoErr(t, err, "GetOrganization")
	if gotOrg.Name != org.Name || gotOrg.MaxBudgetMicros != 5_000_000 {
		t.Fatalf("unexpected organization: %+v", gotOrg)
	}
	orgs, err := repo.ListOrganizations(ctx)
	mustNoErr(t, err, "ListOrganizations")
	if !slices.ContainsFunc(orgs, func(o *domain.Organization) bool { return o.ID == org.ID }) {
		t.Fatalf("expected org %q in ListOrganizations", org.ID)
	}

	team := &domain.Team{
		OrgID:           org.ID,
		Name:            "Platform Team",
		MaxBudgetMicros: 2_000_000,
		IsActive:        true,
	}
	mustNoErr(t, repo.CreateTeam(ctx, team), "CreateTeam")
	team.Name = "Platform Engineering"
	mustNoErr(t, repo.UpdateTeam(ctx, team), "UpdateTeam")
	gotTeam, err := repo.GetTeam(ctx, team.ID)
	mustNoErr(t, err, "GetTeam")
	if gotTeam.Name != "Platform Engineering" {
		t.Fatalf("got team name %q, want %q", gotTeam.Name, "Platform Engineering")
	}

	projRepo, ok := repo.(ProjectAndMembershipRepository)
	if !ok {
		t.Fatalf("repository %T does not implement ProjectAndMembershipRepository", repo)
	}
	project := runProjectCRUDConformance(t, projRepo, org.ID, team.ID)
	user := runUserCRUDConformance(t, repo, org.ID, team.ID)
	runVirtualKeyCRUDConformance(t, repo, org.ID, team.ID, project.ID, user.ID)

	mustNoErr(t, projRepo.DeleteProject(ctx, project.ID), "DeleteProject")
	_, err = projRepo.GetProject(ctx, project.ID)
	mustNotFound(t, err, "GetProject after delete")

	mustNoErr(t, repo.DeleteUser(ctx, user.ID), "DeleteUser")
	mustNoErr(t, repo.DeleteTeam(ctx, team.ID), "DeleteTeam")
	_, err = repo.GetTeam(ctx, team.ID)
	mustNotFound(t, err, "GetTeam after delete")
}

func runProjectCRUDConformance(t *testing.T, projRepo ProjectAndMembershipRepository, orgID, teamID string) *domain.Project {
	t.Helper()
	ctx := t.Context()

	project := &domain.Project{
		OrgID:           orgID,
		TeamID:          teamID,
		Name:            "Inference App",
		Description:     "Primary workload",
		MaxBudgetMicros: 1_000_000,
		IsActive:        true,
	}
	mustNoErr(t, projRepo.CreateProject(ctx, project), "CreateProject")
	project.Description = "Updated workload"
	mustNoErr(t, projRepo.UpdateProject(ctx, project), "UpdateProject")
	gotProject, err := projRepo.GetProject(ctx, project.ID)
	mustNoErr(t, err, "GetProject")
	if gotProject.Description != "Updated workload" {
		t.Fatalf("got project description %q, want %q", gotProject.Description, "Updated workload")
	}
	return project
}

func runUserCRUDConformance(t *testing.T, repo Repository, orgID, teamID string) *domain.User {
	t.Helper()
	ctx := t.Context()

	user := &domain.User{
		OrgID:      orgID,
		TeamID:     teamID,
		Email:      "dev@conformance.example",
		Name:       "Dev User",
		Role:       domain.RoleDeveloper,
		SCIMActive: true,
		IsActive:   true,
	}
	mustNoErr(t, repo.CreateUser(ctx, user), "CreateUser")
	user.Name = "Senior Dev User"
	mustNoErr(t, repo.UpdateUser(ctx, user), "UpdateUser")
	users, err := repo.ListUsers(ctx, orgID)
	mustNoErr(t, err, "ListUsers")
	if len(users) != 1 || users[0].Name != "Senior Dev User" {
		t.Fatalf("unexpected users list: %+v", users)
	}
	return user
}

func runVirtualKeyCRUDConformance(t *testing.T, repo Repository, orgID, teamID, projectID, userID string) {
	t.Helper()
	ctx := t.Context()

	vk := &domain.VirtualKey{
		KeyPrefix:       "gw-conf-1",
		KeyHash:         conformanceKeyHash("conformance-key-hash-crud-001"),
		Name:            "Primary Key",
		OrgID:           orgID,
		TeamID:          teamID,
		ProjectID:       projectID,
		UserID:          userID,
		Role:            domain.RoleDeveloper,
		MaxBudgetMicros: 500_000,
		IsActive:        true,
	}
	mustNoErr(t, repo.CreateVirtualKey(ctx, vk), "CreateVirtualKey")
	byHash, err := repo.GetVirtualKeyByHash(ctx, vk.KeyHash)
	mustNoErr(t, err, "GetVirtualKeyByHash")
	if byHash.ID != vk.ID || byHash.ProjectID != projectID {
		t.Fatalf("unexpected key by hash: %+v", byHash)
	}
	vk.Name = "Renamed Key"
	mustNoErr(t, repo.UpdateVirtualKey(ctx, vk), "UpdateVirtualKey")
	byID, err := repo.GetVirtualKeyByID(ctx, vk.ID)
	mustNoErr(t, err, "GetVirtualKeyByID")
	if byID.Name != "Renamed Key" {
		t.Fatalf("got key name %q, want %q", byID.Name, "Renamed Key")
	}
	mustNoErr(t, repo.RevokeVirtualKey(ctx, vk.ID), "RevokeVirtualKey")
	revoked, err := repo.GetVirtualKeyByID(ctx, vk.ID)
	mustNoErr(t, err, "GetVirtualKeyByID after revoke")
	if revoked.IsActive {
		t.Fatal("expected revoked virtual key to have IsActive=false")
	}
}

type tenantFixture struct {
	org     *domain.Organization
	team    *domain.Team
	project *domain.Project
	user    *domain.User
	key     *domain.VirtualKey
	cred    *domain.ProviderCredential
	group   *domain.ModelGroup
}

func seedTenantFixture(t *testing.T, repo Repository, suffix string, strategy domain.RoutingStrategy) tenantFixture {
	t.Helper()
	ctx := t.Context()
	projRepo := repo.(ProjectAndMembershipRepository)

	org := &domain.Organization{Name: "Tenant " + suffix, Slug: "tenant-" + suffix, IsActive: true}
	mustNoErr(t, repo.CreateOrganization(ctx, org), "CreateOrganization "+suffix)

	team := &domain.Team{OrgID: org.ID, Name: "Team " + suffix, IsActive: true}
	mustNoErr(t, repo.CreateTeam(ctx, team), "CreateTeam "+suffix)

	project := &domain.Project{OrgID: org.ID, TeamID: team.ID, Name: "Proj " + suffix, IsActive: true}
	mustNoErr(t, projRepo.CreateProject(ctx, project), "CreateProject "+suffix)

	user := &domain.User{
		OrgID:    org.ID,
		TeamID:   team.ID,
		Email:    "user-" + suffix + "@tenant.example",
		Name:     "User " + suffix,
		Role:     domain.RoleDeveloper,
		IsActive: true,
	}
	mustNoErr(t, repo.CreateUser(ctx, user), "CreateUser "+suffix)

	vk := &domain.VirtualKey{
		KeyPrefix: "gw-iso-" + suffix,
		KeyHash:   conformanceKeyHash("conformance-iso-hash-" + suffix),
		Name:      "Key " + suffix,
		OrgID:     org.ID,
		TeamID:    team.ID,
		IsActive:  true,
	}
	mustNoErr(t, repo.CreateVirtualKey(ctx, vk), "CreateVirtualKey "+suffix)

	cred := &domain.ProviderCredential{
		OrgID:           org.ID,
		Provider:        domain.ProviderOpenAI,
		Name:            "Cred " + suffix,
		BaseURL:         "https://api.openai.com/v1",
		EncryptedAPIKey: []byte("enc-" + suffix),
		DataNonce:       []byte("dn-" + suffix),
		EncryptedDEK:    []byte("dek-" + suffix),
		DEKNonce:        []byte("kn-" + suffix),
		KeyVersion:      1,
		IsActive:        true,
	}
	mustNoErr(t, repo.CreateProviderCredential(ctx, cred), "CreateProviderCredential "+suffix)

	mg := &domain.ModelGroup{
		OrgID:           org.ID,
		Alias:           "shared-alias",
		RoutingStrategy: strategy,
		IsActive:        true,
	}
	mustNoErr(t, repo.CreateModelGroup(ctx, mg), "CreateModelGroup "+suffix)

	return tenantFixture{org: org, team: team, project: project, user: user, key: vk, cred: cred, group: mg}
}

func runTenantIsolationConformance(t *testing.T, repo Repository) {
	t.Helper()
	ctx := t.Context()
	projRepo := repo.(ProjectAndMembershipRepository)

	a := seedTenantFixture(t, repo, "a", domain.StrategyWeightedShuffle)
	b := seedTenantFixture(t, repo, "b", domain.StrategyRoundRobin)

	teamsA, err := repo.ListTeams(ctx, a.org.ID)
	mustNoErr(t, err, "ListTeams")
	if len(teamsA) != 1 || teamsA[0].ID != a.team.ID {
		t.Fatalf("ListTeams(orgA) = %+v; want only teamA", teamsA)
	}
	projectsA, err := projRepo.ListProjects(ctx, a.org.ID, "")
	mustNoErr(t, err, "ListProjects")
	if len(projectsA) != 1 || projectsA[0].ID != a.project.ID {
		t.Fatalf("ListProjects(orgA) = %+v; want only projA", projectsA)
	}
	usersA, err := repo.ListUsers(ctx, a.org.ID)
	mustNoErr(t, err, "ListUsers")
	if len(usersA) != 1 || usersA[0].ID != a.user.ID {
		t.Fatalf("ListUsers(orgA) = %+v; want only userA", usersA)
	}
	keysA, err := repo.ListVirtualKeys(ctx, a.org.ID)
	mustNoErr(t, err, "ListVirtualKeys")
	if len(keysA) != 1 || keysA[0].ID != a.key.ID {
		t.Fatalf("ListVirtualKeys(orgA) = %+v; want only vkA", keysA)
	}

	assertRoutingTenantIsolation(t, repo, a, b)
}

func assertRoutingTenantIsolation(t *testing.T, repo Repository, a, b tenantFixture) {
	t.Helper()
	ctx := t.Context()

	credsA, err := repo.ListProviderCredentials(ctx, a.org.ID)
	mustNoErr(t, err, "ListProviderCredentials")
	if len(credsA) != 1 || credsA[0].ID != a.cred.ID {
		t.Fatalf("ListProviderCredentials(orgA) = %+v; want only credA", credsA)
	}
	groupsA, err := repo.ListModelGroups(ctx, a.org.ID)
	mustNoErr(t, err, "ListModelGroups")
	if len(groupsA) != 1 || groupsA[0].ID != a.group.ID {
		t.Fatalf("ListModelGroups(orgA) = %+v; want only mgA", groupsA)
	}
	resolvedA, err := repo.GetModelGroupByAlias(ctx, a.org.ID, "shared-alias")
	mustNoErr(t, err, "GetModelGroupByAlias(orgA)")
	if resolvedA.ID != a.group.ID {
		t.Fatalf("GetModelGroupByAlias(orgA) = %+v; want mgA", resolvedA)
	}
	resolvedB, err := repo.GetModelGroupByAlias(ctx, b.org.ID, "shared-alias")
	mustNoErr(t, err, "GetModelGroupByAlias(orgB)")
	if resolvedB.ID != b.group.ID {
		t.Fatalf("GetModelGroupByAlias(orgB) = %+v; want mgB", resolvedB)
	}
}

func runTriStateAllowlistConformance(t *testing.T, repo Repository) {
	t.Helper()
	ctx := t.Context()
	projRepo := repo.(ProjectAndMembershipRepository)

	org := &domain.Organization{Name: "TriState Org", Slug: "tristate-org", IsActive: true}
	mustNoErr(t, repo.CreateOrganization(ctx, org), "CreateOrganization")

	team := &domain.Team{
		OrgID:             org.ID,
		Name:              "Team Inherit",
		AllowedMCPServers: nil,
		AllowedMCPTools:   []string{},
		AllowedA2AAgents:  []string{"agent-alpha"},
		AllowedClientApps: nil,
		IsActive:          true,
	}
	mustNoErr(t, repo.CreateTeam(ctx, team), "CreateTeam")
	gotTeam, err := repo.GetTeam(ctx, team.ID)
	mustNoErr(t, err, "GetTeam")
	assertTriStateInherit(t, gotTeam.AllowedMCPServers, "team.AllowedMCPServers")
	assertTriStateDenyAll(t, gotTeam.AllowedMCPTools, "team.AllowedMCPTools")
	if !slices.Equal(gotTeam.AllowedA2AAgents, []string{"agent-alpha"}) {
		t.Fatalf("team.AllowedA2AAgents = %#v, want [agent-alpha]", gotTeam.AllowedA2AAgents)
	}

	project := &domain.Project{
		OrgID:              org.ID,
		TeamID:             team.ID,
		Name:               "TriState Project",
		AllowedMCPServers:  []string{},
		AllowedMCPTools:    nil,
		AllowedMCPToolsets: []string{"ts-1"},
		AllowedA2AAgents:   nil,
		IsActive:           true,
	}
	mustNoErr(t, projRepo.CreateProject(ctx, project), "CreateProject")
	gotProject, err := projRepo.GetProject(ctx, project.ID)
	mustNoErr(t, err, "GetProject")
	assertTriStateDenyAll(t, gotProject.AllowedMCPServers, "project.AllowedMCPServers")
	assertTriStateInherit(t, gotProject.AllowedMCPTools, "project.AllowedMCPTools")
	if !slices.Equal(gotProject.AllowedMCPToolsets, []string{"ts-1"}) {
		t.Fatalf("project.AllowedMCPToolsets = %#v, want [ts-1]", gotProject.AllowedMCPToolsets)
	}

	assertVirtualKeyTriState(t, repo, org.ID, gotTeam)
}

func assertVirtualKeyTriState(t *testing.T, repo Repository, orgID string, gotTeam *domain.Team) {
	t.Helper()
	ctx := t.Context()

	vk := &domain.VirtualKey{
		KeyPrefix:         "gw-tri-inh",
		KeyHash:           conformanceKeyHash("conformance-tristate-inherit"),
		Name:              "Key Inherit",
		OrgID:             orgID,
		TeamID:            gotTeam.ID,
		AllowedMCPServers: nil,
		AllowedMCPTools:   []string{},
		AllowedA2AAgents:  []string{"agent-beta"},
		AllowedClientApps: []string{},
		IsActive:          true,
	}
	mustNoErr(t, repo.CreateVirtualKey(ctx, vk), "CreateVirtualKey")
	gotKey, err := repo.GetVirtualKeyByID(ctx, vk.ID)
	mustNoErr(t, err, "GetVirtualKeyByID")
	assertTriStateInherit(t, gotKey.AllowedMCPServers, "key.AllowedMCPServers")
	assertTriStateDenyAll(t, gotKey.AllowedMCPTools, "key.AllowedMCPTools")
	assertTriStateDenyAll(t, gotKey.AllowedClientApps, "key.AllowedClientApps")

	if !domain.CheckAllowlist3State(gotKey.AllowedMCPServers, gotTeam.AllowedMCPServers, "srv-any") {
		t.Fatal("expected nil/nil tri-state allowlist to inherit and permit")
	}
	if domain.CheckAllowlist3State(gotKey.AllowedMCPTools, gotTeam.AllowedMCPTools, "tool-any") {
		t.Fatal("expected []string{} tri-state allowlist to deny all")
	}
	if !domain.CheckAllowlist3State(gotKey.AllowedA2AAgents, gotTeam.AllowedA2AAgents, "agent-beta") {
		t.Fatal("expected explicit key allowlist to permit agent-beta")
	}
	if domain.CheckAllowlist3State(gotKey.AllowedA2AAgents, gotTeam.AllowedA2AAgents, "agent-alpha") {
		t.Fatal("expected explicit key allowlist to reject unlisted agent-alpha")
	}
}

func runRoutingConformance(t *testing.T, repo Repository) {
	t.Helper()
	ctx := t.Context()

	org := &domain.Organization{Name: "Routing Org", Slug: "routing-org", IsActive: true}
	mustNoErr(t, repo.CreateOrganization(ctx, org), "CreateOrganization")

	gm := &domain.GlobalModel{
		ID:                    "openai/gpt-4o-mini-conformance",
		Provider:              domain.ProviderOpenAI,
		ModelName:             "gpt-4o-mini-conformance",
		DisplayName:           "GPT-4o Mini Conformance",
		MaxInputTokens:        128_000,
		MaxOutputTokens:       16_384,
		SupportsStreaming:     true,
		SupportsInference:     true,
		InputCostMicrosPer1M:  150_000,
		OutputCostMicrosPer1M: 600_000,
		PricingVersion:        1,
		PricingStatus:         domain.PricingStatusVerified,
		LifecycleStatus:       domain.ModelStatusActive,
	}
	mustNoErr(t, repo.UpsertGlobalModel(ctx, gm), "UpsertGlobalModel")
	gotGM, err := repo.GetGlobalModel(ctx, gm.ID)
	mustNoErr(t, err, "GetGlobalModel")
	if gotGM.InputCostMicrosPer1M != 150_000 {
		t.Fatalf("unexpected global model input cost: %d", gotGM.InputCostMicrosPer1M)
	}
	if gotGM.DiscoveredAt.IsZero() {
		t.Fatalf("expected non-zero GlobalModel.DiscoveredAt on GetGlobalModel, got zero time")
	}
	if gotGM.UpdatedAt.IsZero() {
		t.Fatalf("expected non-zero GlobalModel.UpdatedAt on GetGlobalModel, got zero time")
	}
	listedGMs, err := repo.ListGlobalModels(ctx)
	mustNoErr(t, err, "ListGlobalModels")
	var foundGM *domain.GlobalModel
	for _, candidate := range listedGMs {
		if candidate.ID == gm.ID {
			foundGM = candidate
			break
		}
	}
	if foundGM == nil {
		t.Fatalf("expected global model %q in ListGlobalModels", gm.ID)
	}
	if foundGM.DiscoveredAt.IsZero() || foundGM.UpdatedAt.IsZero() {
		t.Fatalf("expected non-zero timestamps in ListGlobalModels, got discovered_at=%v updated_at=%v", foundGM.DiscoveredAt, foundGM.UpdatedAt)
	}

	cred := &domain.ProviderCredential{
		OrgID:           org.ID,
		Provider:        domain.ProviderOpenAI,
		Name:            "Primary OpenAI",
		BaseURL:         "https://api.openai.com/v1",
		EncryptedAPIKey: []byte("enc-key"),
		DataNonce:       []byte("data-nonce"),
		EncryptedDEK:    []byte("enc-dek"),
		DEKNonce:        []byte("dek-nonce"),
		KeyVersion:      1,
		IsActive:        true,
	}
	mustNoErr(t, repo.CreateProviderCredential(ctx, cred), "CreateProviderCredential")
	rotatedAt := time.Now().UTC().Truncate(time.Second)
	cred.KeyVersion = 2
	cred.EncryptedAPIKey = []byte("enc-key-v2")
	cred.LastRotatedAt = &rotatedAt
	cred.IsActive = false
	mustNoErr(t, repo.UpdateProviderCredential(ctx, cred), "UpdateProviderCredential")
	gotCred, err := repo.GetProviderCredential(ctx, cred.ID)
	mustNoErr(t, err, "GetProviderCredential")
	if gotCred.KeyVersion != 2 || string(gotCred.EncryptedAPIKey) != "enc-key-v2" || gotCred.LastRotatedAt == nil || gotCred.IsActive {
		t.Fatalf("unexpected updated credential: %+v", gotCred)
	}
	cred.IsActive = true
	mustNoErr(t, repo.UpdateProviderCredential(ctx, cred), "Re-enable ProviderCredential")

	mg := &domain.ModelGroup{
		OrgID:            org.ID,
		Alias:            "fast-chat",
		Description:      "Low latency models",
		RoutingStrategy:  domain.StrategyWeightedShuffle,
		MaxRetries:       2,
		CooldownSeconds:  30,
		FailureThreshold: 3,
		IsActive:         true,
	}
	mustNoErr(t, repo.CreateModelGroup(ctx, mg), "CreateModelGroup")
	mg.Description = "Updated low latency models"
	mustNoErr(t, repo.UpdateModelGroup(ctx, mg), "UpdateModelGroup")
	gotMG, err := repo.GetModelGroupByID(ctx, mg.ID)
	mustNoErr(t, err, "GetModelGroupByID")
	if gotMG.Description != "Updated low latency models" {
		t.Fatalf("unexpected model group description: %q", gotMG.Description)
	}

	runDeploymentLifecycleConformance(t, repo, mg, gm, cred)
}

func runDeploymentLifecycleConformance(
	t *testing.T,
	repo Repository,
	mg *domain.ModelGroup,
	gm *domain.GlobalModel,
	cred *domain.ProviderCredential,
) {
	t.Helper()
	ctx := t.Context()

	dep := &domain.Deployment{
		ModelGroupID:   mg.ID,
		GlobalModelID:  gm.ID,
		CredentialID:   cred.ID,
		DeploymentName: "gpt-4o-mini-us-east",
		Region:         "us-east-1",
		Weight:         100,
		RPMCapacity:    1000,
		TPMCapacity:    500_000,
		TimeoutMs:      30_000,
		Priority:       1,
		Tags:           []string{"tier:prod"},
		Status:         domain.DeploymentStatusActive,
	}
	mustNoErr(t, repo.CreateDeployment(ctx, dep), "CreateDeployment")
	gotDep, err := repo.GetDeployment(ctx, dep.ID)
	mustNoErr(t, err, "GetDeployment")
	if gotDep.GlobalModel == nil || gotDep.GlobalModel.ID != gm.ID {
		t.Fatalf("expected hydrated GlobalModel %q on GetDeployment, got %+v", gm.ID, gotDep.GlobalModel)
	}
	if gotDep.Credential == nil || gotDep.Credential.ID != cred.ID {
		t.Fatalf("expected hydrated Credential %q on GetDeployment, got %+v", cred.ID, gotDep.Credential)
	}

	byGroup, err := repo.ListDeploymentsByGroup(ctx, mg.ID)
	mustNoErr(t, err, "ListDeploymentsByGroup")
	if len(byGroup) != 1 || byGroup[0].ID != dep.ID || byGroup[0].GlobalModel == nil || byGroup[0].Credential == nil {
		t.Fatalf("unexpected ListDeploymentsByGroup: %+v", byGroup)
	}

	mustNoErr(t, repo.UpdateDeploymentStatus(ctx, dep.ID, domain.DeploymentStatusCooldown), "UpdateDeploymentStatus")
	afterStatus, err := repo.GetDeployment(ctx, dep.ID)
	mustNoErr(t, err, "GetDeployment after status update")
	if afterStatus.Status != domain.DeploymentStatusCooldown {
		t.Fatalf("expected deployment status cooldown, got %q", afterStatus.Status)
	}

	mustNoErr(t, repo.DeleteDeployment(ctx, dep.ID), "DeleteDeployment")
	_, err = repo.GetDeployment(ctx, dep.ID)
	mustNotFound(t, err, "GetDeployment after delete")

	mustNoErr(t, repo.DeleteModelGroup(ctx, mg.ID), "DeleteModelGroup")
	_, err = repo.GetModelGroupByID(ctx, mg.ID)
	mustNotFound(t, err, "GetModelGroupByID after delete")
}

func runSpendAndAuditOutboxConformance(t *testing.T, repo Repository) {
	t.Helper()
	ctx := t.Context()

	org := &domain.Organization{Name: "FinOps Org", Slug: "finops-org", IsActive: true}
	mustNoErr(t, repo.CreateOrganization(ctx, org), "CreateOrganization")
	vk := &domain.VirtualKey{
		KeyPrefix: "gw-fin-1",
		KeyHash:   conformanceKeyHash("conformance-finops-key-hash"),
		Name:      "FinOps Key",
		OrgID:     org.ID,
		IsActive:  true,
	}
	mustNoErr(t, repo.CreateVirtualKey(ctx, vk), "CreateVirtualKey")

	runSpendOutboxConformance(t, repo, org.ID, vk.ID)
	runAuditOutboxConformance(t, repo, org.ID, vk.ID)
}

func runSpendOutboxConformance(t *testing.T, repo Repository, orgID, vkID string) {
	t.Helper()
	ctx := t.Context()

	team := &domain.Team{
		ID:    "conf-finops-team-1",
		OrgID: orgID,
		Name:  "Conformance FinOps Team",
	}
	mustNoErr(t, repo.CreateTeam(ctx, team), "CreateTeam for spend conformance")

	ev := domain.SpendEvent{
		ID:             "conf-spend-evt-1",
		RequestID:      "req-conf-1",
		OrgID:          orgID,
		TeamID:         team.ID,
		VirtualKeyID:   vkID,
		Endpoint:       "/v1/chat/completions",
		RequestedModel: "fast-chat",
		ResolvedModel:  "openai/gpt-4o-mini",
		Provider:       domain.ProviderOpenAI,
		DeploymentID:   "dep-conf-1",
		Usage: domain.TokenUsage{
			PromptTokens:     100,
			CompletionTokens: 50,
			TotalTokens:      150,
		},
		CostMicros: 42_500,
		LatencyMs:  120,
		StatusCode: 200,
		CreatedAt:  time.Now().UTC().Truncate(time.Second),
	}
	mustNoErr(t, repo.EnqueueSpendEvent(ctx, ev), "EnqueueSpendEvent")
	claimed, err := repo.ClaimSpendEvents(ctx, 10, time.Minute)
	mustNoErr(t, err, "ClaimSpendEvents")
	if len(claimed) != 1 || claimed[0].ID != ev.ID {
		t.Fatalf("ClaimSpendEvents = %+v", claimed)
	}
	mustNoErr(t, repo.RetrySpendEvent(ctx, ev.ID, errors.New("transient sink error"), time.Now().UTC().Add(-time.Second), 5), "RetrySpendEvent")
	reclaimed, err := repo.ClaimSpendEvents(ctx, 10, time.Minute)
	mustNoErr(t, err, "ClaimSpendEvents after retry")
	if len(reclaimed) != 1 || reclaimed[0].ID != ev.ID {
		t.Fatalf("ClaimSpendEvents after retry = %+v", reclaimed)
	}
	mustNoErr(t, repo.RecordSpendBatch(ctx, reclaimed), "RecordSpendBatch")
	mustNoErr(t, repo.MarkSpendEventDelivered(ctx, ev.ID), "MarkSpendEventDelivered")
	remaining, err := repo.ClaimSpendEvents(ctx, 10, time.Minute)
	mustNoErr(t, err, "ClaimSpendEvents after delivery")
	if len(remaining) != 0 {
		t.Fatalf("expected 0 remaining spend events after delivery, got %d", len(remaining))
	}

	logs, err := repo.ListSpendLogs(ctx, orgID, 10)
	mustNoErr(t, err, "ListSpendLogs")
	if len(logs) != 1 || logs[0].CostMicros != 42_500 {
		t.Fatalf("ListSpendLogs = %+v", logs)
	}
	summary, err := repo.GetSpendSummary(ctx, orgID)
	mustNoErr(t, err, "GetSpendSummary")
	if summary.TotalCostMicros != 42_500 || summary.TotalRequests != 1 {
		t.Fatalf("GetSpendSummary = %+v", summary)
	}

	teamSpendRepo, ok := repo.(TeamSpendRepository)
	if !ok {
		t.Fatalf("expected repository %T to implement TeamSpendRepository", repo)
	}
	teamSummaryBefore, err := teamSpendRepo.GetTeamSpendSummary(ctx, orgID, team.ID)
	mustNoErr(t, err, "GetTeamSpendSummary before cache hit")

	// Verify $0 cache hits with unknown pricing status never inflate UnpricedRequests / UnpricedByReason.
	cacheEv := domain.SpendEvent{
		ID:            "spend-conf-cache-hit",
		RequestID:     "req-conf-cache-hit",
		OrgID:         orgID,
		TeamID:        team.ID,
		VirtualKeyID:  vkID,
		Endpoint:      "/v1/chat/completions",
		Modality:      domain.ModalityChat,
		ResolvedModel: "gpt-4o-mini",
		Provider:      domain.ProviderOpenAI,
		PricingStatus: domain.PricingStatusUnknown,
		Usage: domain.TokenUsage{
			PromptTokens:     10,
			CompletionTokens: 5,
			TotalTokens:      15,
		},
		CostMicros: 0,
		CacheHit:   true,
		StatusCode: 200,
		CreatedAt:  time.Now().UTC().Truncate(time.Second),
	}
	mustNoErr(t, repo.RecordSpendBatch(ctx, []domain.SpendEvent{cacheEv}), "RecordSpendBatch cache hit")
	summaryAfterCache, err := repo.GetSpendSummary(ctx, orgID)
	mustNoErr(t, err, "GetSpendSummary after cache hit")
	if summaryAfterCache.TotalRequests != 2 || summaryAfterCache.TotalCostMicros != 42_500 {
		t.Fatalf("GetSpendSummary after cache hit = %+v", summaryAfterCache)
	}
	if summaryAfterCache.UnpricedRequests != summary.UnpricedRequests ||
		summaryAfterCache.UnpricedTokens != summary.UnpricedTokens ||
		summaryAfterCache.UnpricedByReason["unverified_pricing"] != 0 {
		t.Fatalf("cache hit must not count as unpriced: before=(%d,%d,%v) after=(%d,%d,%v)",
			summary.UnpricedRequests, summary.UnpricedTokens, summary.UnpricedByReason,
			summaryAfterCache.UnpricedRequests, summaryAfterCache.UnpricedTokens, summaryAfterCache.UnpricedByReason)
	}
	teamSummaryAfter, err := teamSpendRepo.GetTeamSpendSummary(ctx, orgID, team.ID)
	mustNoErr(t, err, "GetTeamSpendSummary after cache hit")
	if teamSummaryAfter.TotalRequests != 2 || teamSummaryAfter.TotalCostMicros != 42_500 {
		t.Fatalf("GetTeamSpendSummary after cache hit = %+v", teamSummaryAfter)
	}
	if teamSummaryAfter.UnpricedRequests != teamSummaryBefore.UnpricedRequests ||
		teamSummaryAfter.UnpricedTokens != teamSummaryBefore.UnpricedTokens ||
		teamSummaryAfter.UnpricedByReason["unverified_pricing"] != 0 {
		t.Fatalf("team cache hit must not count as unpriced: before=(%d,%d,%v) after=(%d,%d,%v)",
			teamSummaryBefore.UnpricedRequests, teamSummaryBefore.UnpricedTokens, teamSummaryBefore.UnpricedByReason,
			teamSummaryAfter.UnpricedRequests, teamSummaryAfter.UnpricedTokens, teamSummaryAfter.UnpricedByReason)
	}
}

func runAuditOutboxConformance(t *testing.T, repo Repository, orgID, vkID string) {
	t.Helper()
	ctx := t.Context()

	auditLog := &domain.AuditLog{
		OrgID:      orgID,
		ActorID:    "actor-conf-1",
		Action:     "virtual_key.created",
		Resource:   "virtual_key",
		ResourceID: vkID,
		Details:    map[string]any{"source": "conformance"},
	}
	mustNoErr(t, repo.RecordAuditLog(ctx, auditLog), "RecordAuditLog")
	auditLogs, err := repo.ListAuditLogs(ctx, orgID, 10)
	mustNoErr(t, err, "ListAuditLogs")
	if len(auditLogs) != 1 || auditLogs[0].ResourceID != vkID {
		t.Fatalf("ListAuditLogs = %+v", auditLogs)
	}

	mustNoErr(t, repo.EnqueueAuditSIEMOutboxEvent(ctx, auditLog, 100), "EnqueueAuditSIEMOutboxEvent")
	pending, deadLetter, err := repo.GetAuditSIEMOutboxDepths(ctx)
	mustNoErr(t, err, "GetAuditSIEMOutboxDepths")
	if pending != 1 || deadLetter != 0 {
		t.Fatalf("GetAuditSIEMOutboxDepths = (%d, %d), want (1, 0)", pending, deadLetter)
	}
	siemBatch, err := repo.ClaimAuditSIEMOutboxBatch(ctx, "worker-conf-1", 10, time.Minute)
	mustNoErr(t, err, "ClaimAuditSIEMOutboxBatch")
	if len(siemBatch) != 1 {
		t.Fatalf("ClaimAuditSIEMOutboxBatch = %+v", siemBatch)
	}
	mustNoErr(t, repo.MarkAuditSIEMOutboxDelivered(ctx, "worker-conf-1", []string{siemBatch[0].ID}), "MarkAuditSIEMOutboxDelivered")
	pendingAfter, deadAfter, err := repo.GetAuditSIEMOutboxDepths(ctx)
	mustNoErr(t, err, "GetAuditSIEMOutboxDepths after delivery")
	if pendingAfter != 0 || deadAfter != 0 {
		t.Fatalf("GetAuditSIEMOutboxDepths after delivery = (%d, %d), want (0, 0)", pendingAfter, deadAfter)
	}
}
