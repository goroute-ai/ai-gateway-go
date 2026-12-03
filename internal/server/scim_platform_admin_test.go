package server_test

import (
	"context"
	"net/http"
	"testing"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSCIMOrgAdminCannotMutateOrDeprovisionPlatformAdmin(t *testing.T) {
	srv, repo := newSCIMTestServer(t)
	ctx := context.Background()

	require.NoError(t, repo.CreateUser(ctx, &domain.User{
		ID:         "usr_platform_1",
		OrgID:      "org_a",
		Email:      "platadmin@example.com",
		Name:       "Platform Admin",
		Role:       domain.RolePlatformAdmin,
		IsActive:   true,
		SCIMActive: true,
	}))

	orgAdminKey, err := srv.AuthService().IssueVirtualKey(ctx, &domain.VirtualKey{
		OrgID:   "org_a",
		Name:    "org-admin-scim",
		Role:    domain.RoleOrgAdmin,
		KeyType: domain.KeyTypeManagement,
	})
	require.NoError(t, err)

	scimKey, err := srv.AuthService().IssueVirtualKey(ctx, &domain.VirtualKey{
		OrgID:            "org_a",
		Name:             "scim-scoped-key",
		Role:             domain.RoleServiceAccount,
		AllowedEndpoints: []string{"/scim/v2/*"},
	})
	require.NoError(t, err)

	platformAdminKey, err := srv.AuthService().IssueVirtualKey(ctx, &domain.VirtualKey{
		OrgID:   "org_a",
		Name:    "platform-admin-scim",
		Role:    domain.RolePlatformAdmin,
		KeyType: domain.KeyTypeManagement,
	})
	require.NoError(t, err)

	// Org admin and SCIM-scoped keys cannot PUT, PATCH, or DELETE an existing platform_admin.
	for _, tok := range []string{orgAdminKey.RawKey, scimKey.RawKey} {
		recPut := doSCIMReq(t, srv, http.MethodPut, "/scim/v2/Users/usr_platform_1", tok, map[string]any{
			"userName": "platadmin@example.com",
			"active":   false,
			"roles":    []map[string]any{{"value": "developer", "primary": true}},
		})
		assert.Equal(t, http.StatusForbidden, recPut.Code, recPut.Body.String())
		assert.Contains(t, recPut.Header().Get("Content-Type"), "application/scim+json")

		recPatch := doSCIMReq(t, srv, http.MethodPatch, "/scim/v2/Users/usr_platform_1", tok, map[string]any{
			"schemas": []string{"urn:ietf:params:scim:api:messages:2.0:PatchOp"},
			"Operations": []map[string]any{
				{"op": "replace", "path": "active", "value": false},
			},
		})
		assert.Equal(t, http.StatusForbidden, recPatch.Code, recPatch.Body.String())

		recDel := doSCIMReq(t, srv, http.MethodDelete, "/scim/v2/Users/usr_platform_1", tok, nil)
		assert.Equal(t, http.StatusForbidden, recDel.Code, recDel.Body.String())
	}

	// Target platform_admin must remain untouched and active.
	users, err := repo.ListUsers(ctx, "org_a")
	require.NoError(t, err)
	var target *domain.User
	for _, u := range users {
		if u.ID == "usr_platform_1" {
			target = u
		}
	}
	require.NotNil(t, target)
	assert.Equal(t, domain.RolePlatformAdmin, target.Role)
	assert.True(t, target.IsActive)
	assert.True(t, target.SCIMActive)

	// Platform admin CAN update the platform_admin target.
	recPlatPatch := doSCIMReq(t, srv, http.MethodPatch, "/scim/v2/Users/usr_platform_1", platformAdminKey.RawKey, map[string]any{
		"schemas": []string{"urn:ietf:params:scim:api:messages:2.0:PatchOp"},
		"Operations": []map[string]any{
			{"op": "replace", "path": "displayName", "value": "Platform Admin Updated"},
		},
	})
	assert.Equal(t, http.StatusOK, recPlatPatch.Code, recPlatPatch.Body.String())
}
