package scim_test

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/goroute-ai/ai-gateway-go/internal/auth"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/scim"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newTestSCIMService(t *testing.T) (*scim.Service, *storage.MemoryRepository) {
	t.Helper()
	repo := storage.NewMemoryRepository()
	svc := scim.NewService(repo, scim.Dependencies{
		Capabilities: func() storage.Capabilities { return storage.ResolveCapabilities(repo) },
		ConfigFunc:   func() scim.Config { return scim.Config{DefaultOrgID: "org-scim", StrictSCIMRoles: true} },
	})
	return svc, repo
}

func TestParseEqFilterAndMatching(t *testing.T) {
	attr, val, ok := scim.ParseEqFilter(`userName eq "alice@example.com"`)
	require.True(t, ok)
	assert.Equal(t, "username", attr)
	assert.Equal(t, "alice@example.com", val)

	attr2, val2, ok2 := scim.ParseEqFilter(`active EQ true`)
	require.True(t, ok2)
	assert.Equal(t, "active", attr2)
	assert.Equal(t, "true", val2)

	_, _, bad := scim.ParseEqFilter(`userName co "alice"`)
	assert.False(t, bad)

	u := &domain.User{ID: "u-1", Email: "alice@example.com", Name: "Alice", SCIMExternalID: "ext-1", IsActive: true, SCIMActive: true}
	assert.True(t, scim.UserMatchesFilter(u, "username", "ALICE@EXAMPLE.COM"))
	assert.True(t, scim.UserMatchesFilter(u, "externalid", "ext-1"))
	assert.True(t, scim.UserMatchesFilter(u, "active", "true"))
	assert.False(t, scim.UserMatchesFilter(u, "active", "false"))

	id, ok := scim.ExtractMemberFilterValue(`members[value eq "user-42"]`)
	require.True(t, ok)
	assert.Equal(t, "user-42", id)
}

func TestUsers_LifecyclePatchRoleHierarchyAndTenantIsolation(t *testing.T) {
	ctx := t.Context()
	svc, repo := newTestSCIMService(t)

	orgA := "org-a"
	orgB := "org-b"
	require.NoError(t, repo.CreateOrganization(ctx, &domain.Organization{ID: orgA, Name: "Org A", Slug: "org-a", IsActive: true}))
	require.NoError(t, repo.CreateOrganization(ctx, &domain.Organization{ID: orgB, Name: "Org B", Slug: "org-b", IsActive: true}))

	orgAdminCtx := auth.WithOperator(ctx, &domain.OperatorContext{
		ActorID: "admin-a",
		Role:    domain.OperatorRoleOrgAdmin,
		OrgID:   orgA,
	})
	orgAdminCtx = scim.WithScope(orgAdminCtx, scim.Scope{OrgID: orgA, CallerUserID: "admin-a"})

	// Create user in orgA.
	created, sErr := svc.CreateUser(orgAdminCtx, orgA, scim.UserRequest{
		ExternalID:  "ext-alice",
		UserName:    "alice@orga.test",
		DisplayName: "Alice A",
		Roles:       []scim.RoleRef{{Value: "developer"}},
	})
	require.Nil(t, sErr)
	assert.Equal(t, "alice@orga.test", created.UserName)
	assert.True(t, created.Active)

	// Duplicate externalId fails with 409 uniqueness.
	_, dupErr := svc.CreateUser(orgAdminCtx, orgA, scim.UserRequest{
		ExternalID: "ext-alice",
		UserName:   "other@orga.test",
	})
	require.NotNil(t, dupErr)
	assert.Equal(t, http.StatusConflict, dupErr.StatusCode)
	assert.Equal(t, scim.ErrorTypeUniqueness, dupErr.SCIMType)

	// Cross-tenant lookup from orgB returns 404.
	_, crossErr := svc.GetUser(orgAdminCtx, orgB, created.ID)
	require.NotNil(t, crossErr)
	assert.Equal(t, http.StatusNotFound, crossErr.StatusCode)

	// org_admin cannot escalate a user to platform_admin via PATCH.
	_, escErr := svc.PatchUser(orgAdminCtx, orgA, created.ID, scim.PatchRequest{
		Operations: []scim.PatchOpDetail{{
			Op:    scim.PatchOpReplace,
			Path:  "roles",
			Value: json.RawMessage(`[{"value":"platform_admin"}]`),
		}},
	})
	require.NotNil(t, escErr)
	assert.Equal(t, http.StatusForbidden, escErr.StatusCode)

	// Valid PATCH deactivates user and updates displayName.
	patched, pErr := svc.PatchUser(orgAdminCtx, orgA, created.ID, scim.PatchRequest{
		Operations: []scim.PatchOpDetail{
			{Op: scim.PatchOpReplace, Path: "active", Value: json.RawMessage(`false`)},
			{Op: scim.PatchOpReplace, Path: "displayName", Value: json.RawMessage(`"Alice Updated"`)},
		},
	})
	require.Nil(t, pErr)
	assert.False(t, patched.Active)
	assert.Equal(t, "Alice Updated", patched.DisplayName)

	// Filter list by externalId.
	listResp, lErr := svc.ListUsers(orgAdminCtx, orgA, `externalId eq "ext-alice"`, 1, 50)
	require.Nil(t, lErr)
	assert.Equal(t, 1, listResp.TotalResults)

	// Delete user deprovisions cleanly.
	require.Nil(t, svc.DeleteUser(orgAdminCtx, orgA, created.ID))
}

func TestGroups_CreatePatchReplaceAndDeleteGuard(t *testing.T) {
	ctx := t.Context()
	svc, repo := newTestSCIMService(t)
	orgID := "org-grp"
	require.NoError(t, repo.CreateOrganization(ctx, &domain.Organization{ID: orgID, Name: "Org Grp", Slug: "org-grp", IsActive: true}))

	opCtx := auth.WithOperator(ctx, &domain.OperatorContext{
		ActorID: "admin-g",
		Role:    domain.OperatorRoleOrgAdmin,
		OrgID:   orgID,
	})

	u1, err1 := svc.CreateUser(opCtx, orgID, scim.UserRequest{UserName: "u1@grp.test"})
	require.Nil(t, err1)
	u2, err2 := svc.CreateUser(opCtx, orgID, scim.UserRequest{UserName: "u2@grp.test"})
	require.Nil(t, err2)

	grp, gErr := svc.CreateGroup(opCtx, orgID, scim.GroupRequest{
		DisplayName: "Platform Eng",
		Members:     []scim.MemberRef{{Value: u1.ID}},
	})
	require.Nil(t, gErr)
	assert.Equal(t, "Platform Eng", grp.DisplayName)
	require.Len(t, grp.Members, 1)

	// PATCH add u2 and rename group atomically.
	patched, pErr := svc.PatchGroup(opCtx, orgID, grp.ID, scim.PatchRequest{
		Operations: []scim.PatchOpDetail{
			{Op: scim.PatchOpReplace, Path: "displayName", Value: json.RawMessage(`"Core Platform"`)},
			{Op: scim.PatchOpAdd, Path: "members", Value: json.RawMessage(`[{"value":"` + u2.ID + `"}]`)},
		},
	})
	require.Nil(t, pErr)
	assert.Equal(t, "Core Platform", patched.DisplayName)
	assert.Len(t, patched.Members, 2)

	// PATCH remove u1 via RFC 7644 member value filter path.
	patched2, pErr2 := svc.PatchGroup(opCtx, orgID, grp.ID, scim.PatchRequest{
		Operations: []scim.PatchOpDetail{
			{Op: scim.PatchOpRemove, Path: `members[value eq "` + u1.ID + `"]`},
		},
	})
	require.Nil(t, pErr2)
	require.Len(t, patched2.Members, 1)
	assert.Equal(t, u2.ID, patched2.Members[0].Value)

	// Active virtual key blocks group deletion with 409.
	require.NoError(t, repo.CreateVirtualKey(ctx, &domain.VirtualKey{
		ID:       "vk-grp",
		OrgID:    orgID,
		TeamID:   grp.ID,
		Name:     "team-key",
		KeyHash:  "hash-grp",
		IsActive: true,
	}))
	delBlocked := svc.DeleteGroup(opCtx, orgID, grp.ID)
	require.NotNil(t, delBlocked)
	assert.Equal(t, http.StatusConflict, delBlocked.StatusCode)
}
