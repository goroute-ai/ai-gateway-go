package auth

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestJWTKeyMappingTenantScopedResolution(t *testing.T) {
	ctx := context.Background()
	repo := storage.NewMemoryRepository()

	for _, orgID := range []string{"org_a", "org_b"} {
		require.NoError(t, repo.CreateOrganization(ctx, &domain.Organization{
			ID:       orgID,
			Name:     orgID,
			Slug:     orgID,
			IsActive: true,
		}))
	}

	require.NoError(t, repo.CreateJWTKeyMapping(ctx, &domain.JWTKeyMapping{
		ID:           "map_a",
		OrgID:        "org_a",
		Issuer:       "https://idp.example.com",
		ClaimName:    "team",
		ClaimValue:   "platform",
		VirtualKeyID: "vk_a",
	}))
	require.NoError(t, repo.CreateJWTKeyMapping(ctx, &domain.JWTKeyMapping{
		ID:           "map_b",
		OrgID:        "org_b",
		Issuer:       "https://idp.example.com",
		ClaimName:    "team",
		ClaimValue:   "platform",
		VirtualKeyID: "vk_b",
	}))

	gotA, err := repo.ResolveJWTKeyMapping(ctx, "org_a", "https://idp.example.com", "team", "platform")
	require.NoError(t, err)
	assert.Equal(t, "vk_a", gotA.VirtualKeyID)

	gotB, err := repo.ResolveJWTKeyMapping(ctx, "org_b", "https://idp.example.com", "team", "platform")
	require.NoError(t, err)
	assert.Equal(t, "vk_b", gotB.VirtualKeyID)

	_, err = repo.ResolveJWTKeyMapping(ctx, "org_c", "https://idp.example.com", "team", "platform")
	require.ErrorIs(t, err, storage.ErrNotFound)

	// Duplicate in same org fails with ErrConflict.
	err = repo.CreateJWTKeyMapping(ctx, &domain.JWTKeyMapping{
		ID:           "map_a_dup",
		OrgID:        "org_a",
		Issuer:       "https://idp.example.com",
		ClaimName:    "team",
		ClaimValue:   "platform",
		VirtualKeyID: "vk_a_other",
	})
	require.ErrorIs(t, err, storage.ErrConflict)
}

func TestFederatedOrgClaimAndRoleClaimGating(t *testing.T) {
	// allowOrgClaim=false: accepts empty or matching default org, rejects foreign org claim.
	orgID, gwErr := ResolveAuthorizedOrgID("", "org_default", nil, false)
	require.Nil(t, gwErr)
	assert.Equal(t, "org_default", orgID)

	orgID, gwErr = ResolveAuthorizedOrgID("org_default", "org_default", nil, false)
	require.Nil(t, gwErr)
	assert.Equal(t, "org_default", orgID)

	_, gwErr = ResolveAuthorizedOrgID("org_victim", "org_default", nil, false)
	require.NotNil(t, gwErr)
	assert.Equal(t, http.StatusForbidden, gwErr.StatusCode)
	assert.Equal(t, "org_claim_not_allowed", gwErr.Code)

	_, gwErr = ResolveAuthorizedOrgID("", "", nil, false)
	require.NotNil(t, gwErr)
	assert.Equal(t, http.StatusUnauthorized, gwErr.StatusCode)

	// allowOrgClaim=true with AllowedOrgIDs allowlist.
	orgID, gwErr = ResolveAuthorizedOrgID("org_a", "org_default", []string{"org_a", "org_b"}, true)
	require.Nil(t, gwErr)
	assert.Equal(t, "org_a", orgID)

	_, gwErr = ResolveAuthorizedOrgID("org_c", "org_default", []string{"org_a", "org_b"}, true)
	require.NotNil(t, gwErr)
	assert.Equal(t, http.StatusForbidden, gwErr.StatusCode)
	assert.Equal(t, "org_not_allowed", gwErr.Code)

	// JIT provisioning requires explicit org authorization when jitRequireMembership=true.
	assert.False(t, CanJITProvisionOrg("org_other", "org_default", nil, true, true))
	assert.True(t, CanJITProvisionOrg("org_default", "org_default", nil, false, true))
	assert.True(t, CanJITProvisionOrg("org_a", "org_default", []string{"org_a"}, true, true))

	// Raw direct privileged role claims (platform_admin, org_admin, team_admin) are blocked unless explicitly allowed.
	for _, privileged := range []domain.Role{domain.RolePlatformAdmin, domain.RoleOrgAdmin, domain.RoleTeamAdmin} {
		resolved := ResolveMappedRole(string(privileged), nil, nil, "", string(domain.RoleDeveloper), false)
		assert.Equal(t, domain.RoleDeveloper, resolved, "direct claim %s must not elevate when allowPrivilegedClaims=false", privileged)
	}
	// Explicit operator-configured group_role_mappings still work as intended.
	mapped := ResolveMappedRole("", []string{"admins"}, []GroupRoleMappingRule{{Group: "admins", Role: string(domain.RoleOrgAdmin)}}, "", string(domain.RoleDeveloper), false)
	assert.Equal(t, domain.RoleOrgAdmin, mapped)
}

func TestTeamMembershipOverrideRequiresVerifiedMembership(t *testing.T) {
	ctx := context.Background()
	repo := storage.NewMemoryRepository()
	require.NoError(t, repo.CreateOrganization(ctx, &domain.Organization{ID: "org_a", Name: "Org A", Slug: "org-a", IsActive: true}))
	require.NoError(t, repo.CreateTeam(ctx, &domain.Team{ID: "team_victim", OrgID: "org_a", Name: "Victim Team", IsActive: true}))
	require.NoError(t, repo.CreateTeam(ctx, &domain.Team{ID: "team_joined", OrgID: "org_a", Name: "Joined Team", IsActive: true}))

	user := &domain.User{
		ID:       "usr_no_primary_team",
		OrgID:    "org_a",
		TeamID:   "",
		Email:    "dev@example.com",
		Role:     domain.RoleDeveloper,
		IsActive: true,
	}
	require.NoError(t, repo.CreateUser(ctx, user))
	require.NoError(t, repo.UpsertTeamMembership(ctx, &domain.TeamMembership{
		OrgID:  "org_a",
		TeamID: "team_joined",
		UserID: user.ID,
		Role:   domain.RoleDeveloper,
	}))

	svc := NewService(repo, nil, "admin", time.Minute, time.Minute)
	resolver := NewAuthResolver(ResolverConfig{Service: svc, Repo: repo})

	// User without primary team requesting unjoined team must be rejected with 403.
	_, err := resolver.resolveMemberTeamIDOverride(ctx, "org_a", user, "team_victim")
	var gwErr *domain.GatewayError
	require.ErrorAs(t, err, &gwErr)
	assert.Equal(t, http.StatusForbidden, gwErr.StatusCode)
	assert.Equal(t, "team_membership_required", gwErr.Code)

	// User requesting a team they have verified membership in succeeds.
	gotTeam, err := resolver.resolveMemberTeamIDOverride(ctx, "org_a", user, "team_joined")
	require.NoError(t, err)
	assert.Equal(t, "team_joined", gotTeam)
}

func TestPerOrgCaseInsensitiveEmailUniqueness(t *testing.T) {
	ctx := context.Background()
	repo := storage.NewMemoryRepository()

	require.NoError(t, repo.CreateUser(ctx, &domain.User{
		ID: "usr_a1", OrgID: "org_a", Email: "alice@example.com", Role: domain.RoleDeveloper, IsActive: true,
	}))
	// Same email in different org succeeds.
	require.NoError(t, repo.CreateUser(ctx, &domain.User{
		ID: "usr_b1", OrgID: "org_b", Email: "Alice@Example.COM", Role: domain.RoleDeveloper, IsActive: true,
	}))
	// Case-insensitive duplicate in same org returns ErrConflict.
	err := repo.CreateUser(ctx, &domain.User{
		ID: "usr_a2", OrgID: "org_a", Email: "ALICE@example.com", Role: domain.RoleDeveloper, IsActive: true,
	})
	require.ErrorIs(t, err, storage.ErrConflict)

	gotA, err := repo.GetUserByOrgAndEmail(ctx, "org_a", "ALICE@EXAMPLE.COM")
	require.NoError(t, err)
	assert.Equal(t, "usr_a1", gotA.ID)

	gotB, err := repo.GetUserByOrgAndEmail(ctx, "org_b", "alice@example.com")
	require.NoError(t, err)
	assert.Equal(t, "usr_b1", gotB.ID)
}

func TestRevokedVirtualKeyRotationRejected(t *testing.T) {
	ctx := context.Background()
	repo := storage.NewMemoryRepository()
	require.NoError(t, repo.CreateOrganization(ctx, &domain.Organization{ID: "org_a", Name: "Org A", Slug: "org-a", IsActive: true}))
	svc := NewService(repo, nil, "admin-key", time.Minute, time.Minute)

	past := time.Now().UTC().Add(-time.Hour)
	issued, err := svc.IssueVirtualKey(ctx, &domain.VirtualKey{
		OrgID:               "org_a",
		Name:                "rotatable",
		RotationIntervalSec: 3600,
		KeyRotationAt:       &past,
	})
	require.NoError(t, err)

	require.NoError(t, repo.RevokeVirtualKeyWithActor(ctx, issued.ID, "org-admin-1"))

	// Manual rotation on revoked key fails with 409 key_revoked and never resurrects key.
	_, err = svc.RotateVirtualKeyWithGrace(ctx, issued.ID, time.Hour)
	var gwErr *domain.GatewayError
	require.ErrorAs(t, err, &gwErr)
	assert.Equal(t, http.StatusConflict, gwErr.StatusCode)
	assert.Equal(t, "key_revoked", gwErr.Code)

	stored, err := repo.GetVirtualKeyByID(ctx, issued.ID)
	require.NoError(t, err)
	assert.False(t, stored.IsActive)
	assert.NotNil(t, stored.RevokedAt)

	// Scheduled rotation query & worker skip revoked keys.
	due, err := repo.ListVirtualKeysDueForRotation(ctx, time.Now().UTC(), 10)
	require.NoError(t, err)
	assert.Empty(t, due)
}

type countingKeyLookupRepo struct {
	*storage.MemoryRepository
	lookups atomic.Int32
}

func (r *countingKeyLookupRepo) GetVirtualKeyByHash(ctx context.Context, hash string) (*domain.VirtualKey, error) {
	r.lookups.Add(1)
	return r.MemoryRepository.GetVirtualKeyByHash(ctx, hash)
}

func (r *countingKeyLookupRepo) GetVirtualKeyAuthBundleByHash(ctx context.Context, hash string, now time.Time) (*storage.VirtualKeyAuthBundle, error) {
	r.lookups.Add(1)
	return r.MemoryRepository.GetVirtualKeyAuthBundleByHash(ctx, hash, now)
}

func TestUnknownKeyNegativeCacheWorksWhenL1Disconnected(t *testing.T) {
	ctx := context.Background()
	repo := &countingKeyLookupRepo{MemoryRepository: storage.NewMemoryRepository()}
	svc := NewService(repo, nil, "admin-key", time.Minute, time.Minute)
	// Force L1 cache disabled to simulate Redis Pub/Sub disconnect / durable replay lag.
	svc.invalidationStarted.Store(true)
	svc.invalidationCaughtUp.Store(false)
	svc.pubsubConnected.Store(false)
	require.False(t, svc.canUseL1Cache())

	fakeToken := "sk-gw-unknown-token-value-1234567890"
	for range 5 {
		_, err := svc.AuthenticateVirtualKey(ctx, fakeToken)
		require.Error(t, err)
	}
	assert.Equal(t, int32(1), repo.lookups.Load(), "disconnect-safe unknown-key negative cache must absorb repeated DB lookups")
}

func TestEndpointPathNormalizationRejectsTraversal(t *testing.T) {
	allowedAll := []string{"*"}
	allowedKeys := []string{"/admin/v1/keys", "/admin/v1/keys/*", "/mcp/*", "/a2a/v1/agents/demo/*"}

	for _, bad := range []string{
		"",
		"v1/models",
		"/v1/models/../admin/v1/keys",
		"/admin/v1/keys/../organizations",
		"/admin/v1//keys",
		"/v1/./models",
		`/admin/v1/keys\..\organizations`,
		"/auth/cli/complete/../me",
	} {
		assert.False(t, MatchAllowedEndpoints(allowedAll, bad), "wildcard must reject malformed path %q", bad)
		assert.False(t, MatchAllowedEndpoints(allowedKeys, bad), "allowlist must reject malformed path %q", bad)

		cliOp := &domain.OperatorContext{
			ActorID:      "usr-1",
			Role:         domain.OperatorRoleOrgAdmin,
			SessionScope: SessionScopeCLIApproval,
		}
		gwErr := AuthorizeOperatorEndpoint(cliOp, http.MethodPost, bad)
		require.NotNil(t, gwErr, "AuthorizeOperatorEndpoint must reject malformed path %q", bad)
		assert.Equal(t, http.StatusForbidden, gwErr.StatusCode)
	}

	// Trailing-slash routes remain valid and match wildcard prefixes cleanly.
	assert.True(t, MatchAllowedEndpoints(allowedKeys, "/mcp/"))
	assert.True(t, MatchAllowedEndpoints(allowedKeys, "/a2a/v1/agents/demo/"))
	assert.True(t, MatchAllowedEndpoints(allowedKeys, "/admin/v1/keys"))
}

func TestVaultAADBindingCrossOrgTransplantAndLegacyFallback(t *testing.T) {
	vault, err := NewVault(strings.Repeat("c3", 32))
	require.NoError(t, err)

	var fallbackHits atomic.Int32
	vault.SetLegacyAADFallbackHook(func() {
		fallbackHits.Add(1)
	})
	vault.SetAllowLegacyAADFallback(true)

	// 1. AAD-bound credential cannot be transplanted to another org or record ID, even with legacy fallback enabled.
	credA := &domain.ProviderCredential{ID: "cred-1", OrgID: "org_a"}
	require.NoError(t, vault.EncryptCredential(credA, "secret-for-org-a"))

	transplantedOrg := *credA
	transplantedOrg.OrgID = "org_b"
	_, err = vault.DecryptCredential(&transplantedOrg)
	require.Error(t, err, "cross-org credential transplant must fail AEAD authentication even with legacy fallback enabled")

	transplantedID := *credA
	transplantedID.ID = "cred-2"
	_, err = vault.DecryptCredential(&transplantedID)
	require.Error(t, err, "cross-row credential transplant must fail AEAD authentication")

	plain, err := vault.DecryptCredential(credA)
	require.NoError(t, err)
	assert.Equal(t, "secret-for-org-a", plain)
	assert.Zero(t, fallbackHits.Load(), "canonical AAD decrypt must not trigger legacy fallback counter")

	// 2. Legacy nil-AAD string decrypts when allow_legacy_aad_fallback=true and increments counter; fails when false.
	legacyCipher, legacyDEK, err := vault.EncryptString("legacy-secret-value")
	require.NoError(t, err)
	aad := BuildVaultAAD("mcp_servers", "encrypted_auth_secret", "org_a", "srv-1")

	got, err := vault.DecryptStringWithAAD(legacyCipher, legacyDEK, aad)
	require.NoError(t, err)
	assert.Equal(t, "legacy-secret-value", got)
	assert.Equal(t, int32(1), fallbackHits.Load())

	vault.SetAllowLegacyAADFallback(false)
	_, err = vault.DecryptStringWithAAD(legacyCipher, legacyDEK, aad)
	require.Error(t, err, "strict AAD mode must reject legacy nil-AAD ciphertexts")

	// 3. ReWrapStringWithAAD upgrades legacy nil-AAD envelope to canonical AAD-bound envelope under new KEK.
	vault.SetAllowLegacyAADFallback(true)
	newVault, err := NewVault(strings.Repeat("d4", 32))
	require.NoError(t, err)
	newVault.SetAllowLegacyAADFallback(false)

	newCipher, newDEK, err := vault.ReWrapStringWithAAD(legacyCipher, legacyDEK, aad, newVault)
	require.NoError(t, err)
	assert.NotEqual(t, legacyCipher, newCipher)

	upgradedPlain, err := newVault.DecryptStringWithAAD(newCipher, newDEK, aad)
	require.NoError(t, err)
	assert.Equal(t, "legacy-secret-value", upgradedPlain)

	wrongAAD := BuildVaultAAD("mcp_servers", "encrypted_auth_secret", "org_b", "srv-1")
	_, err = newVault.DecryptStringWithAAD(newCipher, newDEK, wrongAAD)
	require.Error(t, err)
	assert.False(t, errors.Is(err, storage.ErrNotFound))
}
