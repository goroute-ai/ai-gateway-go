package gateway_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/goroute-ai/ai-gateway-go/pkg/gateway"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAdminCRUDOrganizationsTeamsUsersQuotasGuardrailsAndEndUsers(t *testing.T) {
	t.Parallel()

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req map[string]any
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":      "chatcmpl_admin_crud_1",
			"object":  "chat.completion",
			"created": 1730000123,
			"model":   "gpt-4o-mini",
			"choices": []map[string]any{{
				"index":         0,
				"message":       map[string]any{"role": "assistant", "content": "Contact alice@example.com for details."},
				"finish_reason": "stop",
			}},
			"usage": map[string]any{"prompt_tokens": 6, "completion_tokens": 5, "total_tokens": 11},
		})
	}))
	defer upstream.Close()

	gw, err := gateway.New(
		gateway.WithSilentLogs(),
		gateway.WithAllowPrivateNetworks(),
		gateway.WithModelList(gateway.ModelEntry{
			ModelName: "fast",
			Model:     "openai/gpt-4o-mini",
			APIKey:    "sk-test-admin-crud",
			APIBase:   upstream.URL,
		}),
	)
	require.NoError(t, err)
	defer gw.Close()

	ctx := context.Background()

	// 1. Organizations: Create & List
	org, err := gw.CreateOrganization(ctx, gateway.OrganizationCreateRequest{
		Name:            "Acme Research",
		Slug:            "acme-research",
		MaxBudgetMicros: 50_000_000,
		RPMLimit:        120,
		Metadata:        map[string]string{"tier": "enterprise"},
	})
	require.NoError(t, err)
	require.NotEmpty(t, org.ID)
	assert.Equal(t, "acme-research", org.Slug)
	assert.Equal(t, int64(50_000_000), org.MaxBudgetMicros)

	orgs, err := gw.ListOrganizations(ctx)
	require.NoError(t, err)
	assert.True(t, containsID(orgs, func(o gateway.OrganizationConfig) string { return o.ID }, org.ID))

	updatedOrgName := "Acme Research Updated"
	updatedBudget := int64(75_000_000)
	updatedOrg, err := gw.UpdateOrganization(ctx, org.ID, gateway.OrganizationUpdateRequest{
		Name:            &updatedOrgName,
		MaxBudgetMicros: &updatedBudget,
	})
	require.NoError(t, err)
	assert.Equal(t, updatedOrgName, updatedOrg.Name)
	assert.Equal(t, updatedBudget, updatedOrg.MaxBudgetMicros)

	// 2. Teams: Create & List (including tri-state empty allowlist preservation)
	team, err := gw.CreateTeam(ctx, gateway.TeamCreateRequest{
		OrgID:             "org_default",
		Name:              "Platform RAG",
		MaxBudgetMicros:   10_000_000,
		RPMLimit:          60,
		AllowedModels:     []string{"fast"},
		AllowedMCPServers: []string{},
	})
	require.NoError(t, err)
	require.NotEmpty(t, team.ID)
	assert.Equal(t, "Platform RAG", team.Name)

	teams, err := gw.ListTeams(ctx, "org_default")
	require.NoError(t, err)
	assert.True(t, containsID(teams, func(tm gateway.TeamConfig) string { return tm.ID }, team.ID))

	// 3. Users: Create & List
	user, err := gw.CreateUser(ctx, gateway.UserCreateRequest{
		OrgID:  "org_default",
		TeamID: team.ID,
		Email:  "engineer@example.com",
		Name:   "Lead Engineer",
		Role:   "developer",
	})
	require.NoError(t, err)
	require.NotEmpty(t, user.ID)
	assert.Equal(t, team.ID, user.TeamID)

	users, err := gw.ListUsers(ctx, "org_default")
	require.NoError(t, err)
	assert.True(t, containsID(users, func(u gateway.UserConfig) string { return u.ID }, user.ID))

	// 4. Quota Policies: Upsert, List (with TPDLimit persistence), Delete
	quota, err := gw.UpsertQuotaPolicy(ctx, gateway.QuotaPolicyRequest{
		OrgID:         "org_default",
		ScopeType:     "team",
		ScopeID:       team.ID,
		ModelPattern:  "fast",
		RPMLimit:      30,
		TPMLimit:      50_000,
		TPDLimit:      500_000,
		MaxConcurrent: 4,
	})
	require.NoError(t, err)
	require.NotEmpty(t, quota.ID)
	assert.Equal(t, int64(500_000), quota.TPDLimit)

	quotas, err := gw.ListQuotaPolicies(ctx, gateway.QuotaPolicyFilter{
		OrgID:      "org_default",
		ScopeType:  "team",
		ScopeID:    team.ID,
		ActiveOnly: true,
	})
	require.NoError(t, err)
	require.Len(t, quotas, 1)
	assert.Equal(t, quota.ID, quotas[0].ID)
	assert.Equal(t, int64(500_000), quotas[0].TPDLimit)

	require.NoError(t, gw.DeleteQuotaPolicy(ctx, quota.ID))
	quotasAfterDelete, err := gw.ListQuotaPolicies(ctx, gateway.QuotaPolicyFilter{
		OrgID:     "org_default",
		ScopeType: "team",
		ScopeID:   team.ID,
	})
	require.NoError(t, err)
	assert.Empty(t, quotasAfterDelete)

	// 5. End Users: Upsert, List, Delete
	eu, err := gw.UpsertEndUser(ctx, gateway.EndUserUpsertRequest{
		OrgID:           "org_default",
		EndUserID:       "customer-42",
		Alias:           "VIP Customer",
		MaxBudgetMicros: 2_500_000,
		RPMLimit:        15,
		TPDLimit:        100_000,
		Metadata:        map[string]string{"plan": "pro"},
	})
	require.NoError(t, err)
	require.NotEmpty(t, eu.ID)
	assert.Equal(t, "customer-42", eu.EndUserID)
	assert.Equal(t, int64(100_000), eu.TPDLimit)

	endUsers, err := gw.ListEndUsers(ctx, gateway.EndUserFilter{
		OrgID:      "org_default",
		EndUserID:  "customer-42",
		ActiveOnly: true,
	})
	require.NoError(t, err)
	require.Len(t, endUsers, 1)
	assert.Equal(t, eu.ID, endUsers[0].ID)

	gotEU, err := gw.GetEndUser(ctx, eu.ID)
	require.NoError(t, err)
	assert.Equal(t, "customer-42", gotEU.EndUserID)
	assert.Equal(t, int64(100_000), gotEU.TPDLimit)

	require.NoError(t, gw.DeleteEndUser(ctx, eu.ID))
	endUsersAfterDelete, err := gw.ListEndUsers(ctx, gateway.EndUserFilter{
		OrgID:     "org_default",
		EndUserID: "customer-42",
	})
	require.NoError(t, err)
	assert.Empty(t, endUsersAfterDelete)

	// 6. Org Layer 0 Guardrail Policy: Set, Get, and verify live enforcement
	pol, err := gw.SetOrgGuardrailPolicy(ctx, "org_default", gateway.OrgGuardrailPolicyRequest{
		EnablePIIDetection: true,
		PIIAction:          "redact",
		RedactOutputPII:    true,
	})
	require.NoError(t, err)
	assert.True(t, pol.EnablePIIDetection)
	assert.True(t, pol.ScanAllRoles, "omitting ScanAllRoles must preserve default true")
	assert.True(t, pol.RedactOutputPII)

	fetchedPol, err := gw.GetOrgGuardrailPolicy(ctx, "org_default")
	require.NoError(t, err)
	assert.Equal(t, "redact", fetchedPol.PIIAction)
	assert.True(t, fetchedPol.RedactOutputPII)

	// Verify Layer 0 policy is active on live chat inference (output PII redacted).
	chatRes, err := gw.Chat(ctx, "fast", "share contact")
	require.NoError(t, err)
	assert.NotContains(t, chatRes.Content, "alice@example.com")
	assert.True(t, chatRes.GuardrailRedacted)
	assert.Equal(t, "redact", chatRes.GuardrailAction)

	// 7. Scoped virtual key client via WithKey must NOT escalate to admin CRUD routes.
	vk, err := gw.CreateVirtualKey(ctx, gateway.VirtualKeyRequest{
		Name:          "non-admin-dev-key",
		OrgID:         "org_default",
		TeamID:        team.ID,
		Role:          "developer",
		AllowedModels: []string{"fast"},
	})
	require.NoError(t, err)

	scoped := gw.WithKey(vk.Key)
	assertAdminRejected(t, func() error {
		_, err := scoped.CreateOrganization(ctx, gateway.OrganizationCreateRequest{Name: "Blocked", Slug: "blocked"})
		return err
	})
	assertAdminRejected(t, func() error {
		_, err := scoped.UpdateOrganization(ctx, org.ID, gateway.OrganizationUpdateRequest{Name: &updatedOrgName})
		return err
	})
	assertAdminRejected(t, func() error {
		_, err := scoped.GetEndUser(ctx, "customer-42")
		return err
	})
	assertAdminRejected(t, func() error {
		_, err := scoped.CreateTeam(ctx, gateway.TeamCreateRequest{Name: "Blocked Team"})
		return err
	})
	assertAdminRejected(t, func() error {
		_, err := scoped.UpsertQuotaPolicy(ctx, gateway.QuotaPolicyRequest{ScopeType: "team", ScopeID: team.ID, RPMLimit: 1})
		return err
	})
	assertAdminRejected(t, func() error {
		_, err := scoped.SetOrgGuardrailPolicy(ctx, "org_default", gateway.OrgGuardrailPolicyRequest{EnablePIIDetection: false})
		return err
	})
	assertAdminRejected(t, func() error {
		_, err := scoped.UpsertEndUser(ctx, gateway.EndUserUpsertRequest{EndUserID: "blocked-eu", RPMLimit: 1})
		return err
	})
}

func containsID[T any](items []T, idFn func(T) string, target string) bool {
	for _, item := range items {
		if idFn(item) == target {
			return true
		}
	}
	return false
}

func assertAdminRejected(t *testing.T, fn func() error) {
	t.Helper()
	err := fn()
	require.Error(t, err)
	assert.True(t, strings.Contains(err.Error(), "403") || strings.Contains(err.Error(), "401"), "expected 401/403, got: %v", err)
}
