package server_test

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/server"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestKeyPresetEscalationAndControlPlaneEndpointEnforcement(t *testing.T) {
	ctx := context.Background()
	repo := storage.NewMemoryRepository()
	cfg := config.Default()
	cfg.Auth.MasterAdminKey = "sk-master-preset-authz-" + strings.Repeat("a", 12)
	cfg.Auth.MasterEncryptionKey = strings.Repeat("02", 32)

	srv, err := server.New(cfg, repo, nil, nil)
	require.NoError(t, err)

	require.NoError(t, repo.CreateOrganization(ctx, &domain.Organization{
		ID:                     "org_1",
		Name:                   "Org 1",
		IsActive:               true,
		DeveloperSelfServeKeys: true,
	}))
	require.NoError(t, repo.CreateTeam(ctx, &domain.Team{
		ID:       "team_1",
		OrgID:    "org_1",
		Name:     "Team 1",
		IsActive: true,
	}))
	require.NoError(t, repo.CreateUser(ctx, &domain.User{
		ID:       "usr_dev",
		OrgID:    "org_1",
		TeamID:   "team_1",
		Email:    "dev@example.com",
		Role:     domain.RoleDeveloper,
		IsActive: true,
	}))
	require.NoError(t, repo.CreateUser(ctx, &domain.User{
		ID:       "usr_ta",
		OrgID:    "org_1",
		TeamID:   "team_1",
		Email:    "ta@example.com",
		Role:     domain.RoleTeamAdmin,
		IsActive: true,
	}))

	orgAdminKey, err := srv.AuthService().IssueVirtualKey(ctx, &domain.VirtualKey{
		OrgID:   "org_1",
		Name:    "org-admin",
		Role:    domain.RoleOrgAdmin,
		KeyType: domain.KeyTypeManagement,
	})
	require.NoError(t, err)

	teamAdminKey, err := srv.AuthService().IssueVirtualKey(ctx, &domain.VirtualKey{
		OrgID:            "org_1",
		TeamID:           "team_1",
		UserID:           "usr_ta",
		Name:             "team-admin",
		Role:             domain.RoleTeamAdmin,
		KeyType:          domain.KeyTypeDefault,
		AllowedEndpoints: []string{"/admin/v1/*"},
	})
	require.NoError(t, err)

	devKey, err := srv.AuthService().IssueVirtualKey(ctx, &domain.VirtualKey{
		OrgID:            "org_1",
		TeamID:           "team_1",
		UserID:           "usr_dev",
		Name:             "dev-self",
		Role:             domain.RoleDeveloper,
		KeyType:          domain.KeyTypeDefault,
		AllowedEndpoints: []string{"/v1/self/*"},
	})
	require.NoError(t, err)

	t.Run("team_admin cannot create management or read_only key via preset", func(t *testing.T) {
		for _, kt := range []domain.KeyType{domain.KeyTypeManagement, domain.KeyTypeReadOnly} {
			rec := doAdminJSONRequest(t, srv.Handler(), http.MethodPost, "/admin/v1/keys", teamAdminKey.RawKey, map[string]any{
				"org_id":   "org_1",
				"team_id":  "team_1",
				"name":     "escalate-" + string(kt),
				"key_type": kt,
			})
			assert.Equal(t, http.StatusForbidden, rec.Code, "key_type=%s body=%s", kt, rec.Body.String())
		}
	})

	t.Run("team_admin omitted endpoints with default key_type does not grant wildcard", func(t *testing.T) {
		rec := doAdminJSONRequest(t, srv.Handler(), http.MethodPost, "/admin/v1/keys", teamAdminKey.RawKey, map[string]any{
			"org_id":   "org_1",
			"team_id":  "team_1",
			"name":     "team-default-key",
			"key_type": "default",
		})
		require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
		var created domain.VirtualKey
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &created))
		assert.NotContains(t, created.AllowedEndpoints, "*")
		assert.NotContains(t, created.AllowedEndpoints, "/admin/v1/*")
	})

	t.Run("team_admin cannot convert existing llm_api key to management or read_only via PUT", func(t *testing.T) {
		recCreate := doAdminJSONRequest(t, srv.Handler(), http.MethodPost, "/admin/v1/keys", teamAdminKey.RawKey, map[string]any{
			"org_id":   "org_1",
			"team_id":  "team_1",
			"name":     "team-llm-key",
			"key_type": "llm_api",
		})
		require.Equal(t, http.StatusCreated, recCreate.Code, recCreate.Body.String())
		var created domain.VirtualKey
		require.NoError(t, json.Unmarshal(recCreate.Body.Bytes(), &created))

		for _, kt := range []domain.KeyType{domain.KeyTypeManagement, domain.KeyTypeReadOnly} {
			recUpd := doAdminJSONRequest(t, srv.Handler(), http.MethodPut, "/admin/v1/keys/"+created.ID, teamAdminKey.RawKey, map[string]any{
				"key_type": kt,
			})
			assert.Equal(t, http.StatusForbidden, recUpd.Code, "update key_type=%s body=%s", kt, recUpd.Body.String())
		}

		// Switching llm_api -> default without allowed_endpoints must not grant "*".
		recDef := doAdminJSONRequest(t, srv.Handler(), http.MethodPut, "/admin/v1/keys/"+created.ID, teamAdminKey.RawKey, map[string]any{
			"key_type": "default",
		})
		require.Equal(t, http.StatusOK, recDef.Code, recDef.Body.String())
		var switched domain.VirtualKey
		require.NoError(t, json.Unmarshal(recDef.Body.Bytes(), &switched))
		assert.NotContains(t, switched.AllowedEndpoints, "*")
	})

	t.Run("developer self-service cannot mint read_only org_viewer key", func(t *testing.T) {
		rec := doAdminJSONRequest(t, srv.Handler(), http.MethodPost, "/v1/self/keys", devKey.RawKey, map[string]any{
			"team_id":  "team_1",
			"name":     "self-readonly-escalation",
			"key_type": "read_only",
		})
		assert.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
	})

	t.Run("explicit empty allowed_endpoints stays deny-all on create and blocks admin routes", func(t *testing.T) {
		rec := doAdminJSONRequest(t, srv.Handler(), http.MethodPost, "/admin/v1/keys", orgAdminKey.RawKey, map[string]any{
			"org_id":            "org_1",
			"name":              "explicit-empty-mgmt",
			"key_type":          "management",
			"allowed_endpoints": []string{},
		})
		require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
		var created domain.VirtualKey
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &created))
		assert.Empty(t, created.AllowedEndpoints)

		recList := doAdminJSONRequest(t, srv.Handler(), http.MethodGet, "/admin/v1/keys", created.RawKey, nil)
		assert.Equal(t, http.StatusForbidden, recList.Code, recList.Body.String())
	})

	t.Run("narrowed management key blocked on SCIM v2 endpoints", func(t *testing.T) {
		narrowMgmt, err := srv.AuthService().IssueVirtualKey(ctx, &domain.VirtualKey{
			OrgID:            "org_1",
			Name:             "narrow-mgmt-keys-only",
			Role:             domain.RoleOrgAdmin,
			KeyType:          domain.KeyTypeManagement,
			AllowedEndpoints: []string{"/admin/v1/keys"},
		})
		require.NoError(t, err)

		recSCIM := doAdminJSONRequest(t, srv.Handler(), http.MethodGet, "/scim/v2/Users", narrowMgmt.RawKey, nil)
		assert.Equal(t, http.StatusForbidden, recSCIM.Code, recSCIM.Body.String())
	})

	t.Run("positive controls: org_admin can create management and read_only keys", func(t *testing.T) {
		rec := doAdminJSONRequest(t, srv.Handler(), http.MethodPost, "/admin/v1/keys", orgAdminKey.RawKey, map[string]any{
			"org_id":   "org_1",
			"name":     "valid-mgmt",
			"key_type": "management",
		})
		require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
		var created domain.VirtualKey
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &created))
		assert.Equal(t, domain.RoleOrgAdmin, created.Role)
		assert.Equal(t, []string{"/admin/v1/*"}, created.AllowedEndpoints)
	})
}
