package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/server"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
	"github.com/stretchr/testify/require"
)

type contractClient struct {
	t         *testing.T
	handler   http.Handler
	validator *specValidator
	headers   map[string]string
}

func (c *contractClient) do(method, path string, body any, contentType string) (int, []byte) {
	c.t.Helper()
	var raw []byte
	if body != nil {
		var err error
		raw, err = json.Marshal(body)
		require.NoError(c.t, err)
	}
	req := httptest.NewRequest(method, "http://localhost:8080"+path, bytes.NewReader(raw))
	if body != nil {
		if contentType == "" {
			contentType = "application/json"
		}
		req.Header.Set("Content-Type", contentType)
	}
	for k, v := range c.headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	c.handler.ServeHTTP(rec, req)
	c.validator.assertRequestResponse(c.t, req, raw, rec.Code, rec.Header(), rec.Body.Bytes())
	return rec.Code, rec.Body.Bytes()
}

func decodeJSONMap(t *testing.T, body []byte) map[string]any {
	t.Helper()
	var out map[string]any
	require.NoError(t, json.Unmarshal(body, &out), "invalid JSON body: %s", string(body))
	return out
}

func newContractTestServer(t *testing.T) (*server.GatewayServer, *storage.MemoryRepository, string) {
	t.Helper()
	repo := storage.NewMemoryRepository()
	cfg := defaultTestConfig()
	cfg.Server.PublicBaseURL = "http://localhost:8080"
	cfg.Auth.MasterAdminKey = "sk-gw-cp-contract-admin"
	cfg.Auth.MasterEncryptionKey = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	cfg.Security.Network.OutboundSSRF.AllowPrivateNetworks = true
	cfg.Security.Network.OutboundSSRF.AllowInsecureHTTP = true
	cfg.MCP.Enabled = true
	cfg.A2A.Enabled = true
	cfg.A2A.EnableJSONRPC = true
	cfg.A2A.EnableHTTPJSON = true

	gw, err := server.New(cfg, repo, nil, nil)
	require.NoError(t, err)
	t.Cleanup(func() {
		_ = gw.Shutdown(context.Background())
	})
	return gw, repo, cfg.Auth.MasterAdminKey
}

func TestControlPlane_AdminAndAuth_OpenAPIContract(t *testing.T) {
	gwValidator := loadSpecValidator(t, filepath.Join("docs", "openapi", "gateway.openapi.yaml"))
	gw, repo, adminKey := newContractTestServer(t)

	admin := &contractClient{
		t:         t,
		handler:   gw.Handler(),
		validator: gwValidator,
		headers:   map[string]string{"Authorization": "Bearer " + adminKey},
	}

	orgID := verifyAdminIdentityCRUD(t, admin)
	verifyAdminRoutingAndKeyCRUD(t, admin, repo, orgID)
	verifyAdminGovernanceAndTelemetry(t, admin, orgID)
	verifyAdminMCPAndA2ACRUD(t, admin, orgID)
	verifyAuthContractEndpoints(t, gw.Handler(), gwValidator, adminKey)
	verifyGatewayErrorEnvelopes(t, gw, gwValidator, adminKey, orgID)
}

func verifyAdminIdentityCRUD(t *testing.T, admin *contractClient) string {
	t.Helper()

	// Organizations
	st, body := admin.do(http.MethodPost, "/admin/v1/organizations", map[string]any{
		"name": "Contract CP Org",
		"slug": "contract-cp-org",
	}, "")
	require.Equal(t, http.StatusCreated, st, string(body))
	orgID := decodeJSONMap(t, body)["id"].(string)

	st, body = admin.do(http.MethodGet, "/admin/v1/organizations", nil, "")
	require.Equal(t, http.StatusOK, st, string(body))

	st, body = admin.do(http.MethodPut, "/admin/v1/organizations/"+orgID, map[string]any{
		"name":      "Contract CP Org Updated",
		"is_active": true,
	}, "")
	require.Equal(t, http.StatusOK, st, string(body))

	// Teams
	st, body = admin.do(http.MethodPost, "/admin/v1/teams", map[string]any{
		"org_id": orgID,
		"name":   "Contract Team",
	}, "")
	require.Equal(t, http.StatusCreated, st, string(body))
	teamID := decodeJSONMap(t, body)["id"].(string)

	st, body = admin.do(http.MethodGet, "/admin/v1/teams?org_id="+orgID, nil, "")
	require.Equal(t, http.StatusOK, st, string(body))

	st, body = admin.do(http.MethodPut, "/admin/v1/teams/"+teamID, map[string]any{
		"name": "Contract Team Updated",
	}, "")
	require.Equal(t, http.StatusOK, st, string(body))

	// Projects
	st, body = admin.do(http.MethodPost, "/admin/v1/projects", map[string]any{
		"org_id":  orgID,
		"team_id": teamID,
		"name":    "Contract Project",
	}, "")
	require.Equal(t, http.StatusCreated, st, string(body))
	projectID := decodeJSONMap(t, body)["id"].(string)

	st, body = admin.do(http.MethodGet, "/admin/v1/projects?org_id="+orgID, nil, "")
	require.Equal(t, http.StatusOK, st, string(body))

	st, body = admin.do(http.MethodPut, "/admin/v1/projects/"+projectID, map[string]any{
		"name": "Contract Project Updated",
	}, "")
	require.Equal(t, http.StatusOK, st, string(body))

	st, body = admin.do(http.MethodDelete, "/admin/v1/projects/"+projectID, nil, "")
	require.Equal(t, http.StatusOK, st, string(body))

	// Users
	st, body = admin.do(http.MethodPost, "/admin/v1/users", map[string]any{
		"org_id":  orgID,
		"team_id": teamID,
		"email":   "cp-user@contract.example",
		"name":    "CP User",
		"role":    "developer",
	}, "")
	require.Equal(t, http.StatusCreated, st, string(body))
	userID := decodeJSONMap(t, body)["id"].(string)

	st, body = admin.do(http.MethodGet, "/admin/v1/users?org_id="+orgID, nil, "")
	require.Equal(t, http.StatusOK, st, string(body))

	st, body = admin.do(http.MethodPut, "/admin/v1/users/"+userID, map[string]any{
		"name": "CP User Updated",
		"role": "developer",
	}, "")
	require.Equal(t, http.StatusOK, st, string(body))

	st, body = admin.do(http.MethodDelete, "/admin/v1/users/"+userID, nil, "")
	require.Equal(t, http.StatusOK, st, string(body))

	st, body = admin.do(http.MethodDelete, "/admin/v1/teams/"+teamID, nil, "")
	require.Equal(t, http.StatusOK, st, string(body))

	return orgID
}

func verifyAdminRoutingAndKeyCRUD(t *testing.T, admin *contractClient, repo *storage.MemoryRepository, orgID string) {
	t.Helper()

	// Virtual keys (including explicit null tri-state allowlists = Inherit)
	st, body := admin.do(http.MethodPost, "/admin/v1/keys", map[string]any{
		"org_id":               orgID,
		"name":                 "cp-contract-key",
		"allowed_mcp_servers":  nil,
		"allowed_mcp_tools":    nil,
		"allowed_mcp_toolsets": nil,
		"allowed_a2a_agents":   nil,
		"allowed_client_apps":  nil,
	}, "")
	require.Equal(t, http.StatusCreated, st, string(body))
	createdKey := decodeJSONMap(t, body)
	keyID := createdKey["id"].(string)
	require.Nil(t, createdKey["allowed_mcp_servers"])
	require.Nil(t, createdKey["allowed_a2a_agents"])
	require.Nil(t, createdKey["allowed_client_apps"])

	st, body = admin.do(http.MethodGet, "/admin/v1/keys?org_id="+orgID, nil, "")
	require.Equal(t, http.StatusOK, st, string(body))

	st, body = admin.do(http.MethodGet, "/admin/v1/keys/"+keyID, nil, "")
	require.Equal(t, http.StatusOK, st, string(body))
	fetchedKey := decodeJSONMap(t, body)
	require.Nil(t, fetchedKey["allowed_mcp_servers"])
	require.Nil(t, fetchedKey["allowed_a2a_agents"])
	require.Nil(t, fetchedKey["allowed_client_apps"])

	st, body = admin.do(http.MethodPut, "/admin/v1/keys/"+keyID, map[string]any{
		"name": "cp-contract-key-updated",
	}, "")
	require.Equal(t, http.StatusOK, st, string(body))

	st, body = admin.do(http.MethodPost, "/admin/v1/keys/"+keyID+"/rotate", map[string]any{
		"grace_period_seconds": 60,
	}, "")
	require.Equal(t, http.StatusOK, st, string(body))

	st, body = admin.do(http.MethodPost, "/admin/v1/keys/"+keyID+"/revoke", nil, "")
	require.Equal(t, http.StatusOK, st, string(body))

	// Credentials
	st, body = admin.do(http.MethodPost, "/admin/v1/credentials", map[string]any{
		"org_id":   orgID,
		"provider": "openai",
		"name":     "cp-openai-cred",
		"secret":   "sk-test-cp-cred",
		"base_url": "http://127.0.0.1:18080/v1",
	}, "")
	require.Equal(t, http.StatusCreated, st, string(body))
	credID := decodeJSONMap(t, body)["id"].(string)

	st, body = admin.do(http.MethodGet, "/admin/v1/credentials?org_id="+orgID, nil, "")
	require.Equal(t, http.StatusOK, st, string(body))

	// Model groups
	st, body = admin.do(http.MethodPost, "/admin/v1/model-groups", map[string]any{
		"org_id":           orgID,
		"alias":            "cp-gpt",
		"routing_strategy": "weighted_shuffle",
	}, "")
	require.Equal(t, http.StatusCreated, st, string(body))
	groupID := decodeJSONMap(t, body)["id"].(string)

	st, body = admin.do(http.MethodGet, "/admin/v1/model-groups?org_id="+orgID, nil, "")
	require.Equal(t, http.StatusOK, st, string(body))

	st, body = admin.do(http.MethodGet, "/admin/v1/model-groups/"+groupID, nil, "")
	require.Equal(t, http.StatusOK, st, string(body))

	st, body = admin.do(http.MethodPut, "/admin/v1/model-groups/"+groupID, map[string]any{
		"alias":            "cp-gpt-v2",
		"routing_strategy": "latency_based",
	}, "")
	require.Equal(t, http.StatusOK, st, string(body))

	// Deployments
	gmID := "openai/gpt-4o-mini"
	require.NoError(t, repo.UpsertGlobalModel(context.Background(), &domain.GlobalModel{
		ID:                gmID,
		Provider:          domain.ProviderOpenAI,
		ModelName:         "gpt-4o-mini",
		SupportsInference: true,
		LifecycleStatus:   domain.ModelStatusActive,
		PricingStatus:     domain.PricingStatusVerified,
	}))

	st, body = admin.do(http.MethodPost, "/admin/v1/deployments", map[string]any{
		"model_group_id":  groupID,
		"global_model_id": gmID,
		"credential_id":   credID,
		"deployment_name": "cp-gpt-dep",
		"weight":          1,
	}, "")
	require.Equal(t, http.StatusCreated, st, string(body))
	depID := decodeJSONMap(t, body)["id"].(string)

	st, body = admin.do(http.MethodGet, "/admin/v1/deployments?model_group_id="+groupID, nil, "")
	require.Equal(t, http.StatusOK, st, string(body))

	st, body = admin.do(http.MethodGet, "/admin/v1/deployments/"+depID, nil, "")
	require.Equal(t, http.StatusOK, st, string(body))

	st, body = admin.do(http.MethodPatch, "/admin/v1/deployments/"+depID, map[string]any{
		"weight": 2,
	}, "")
	require.Equal(t, http.StatusOK, st, string(body))

	st, body = admin.do(http.MethodDelete, "/admin/v1/deployments/"+depID, nil, "")
	require.Equal(t, http.StatusOK, st, string(body))

	st, body = admin.do(http.MethodDelete, "/admin/v1/model-groups/"+groupID, nil, "")
	require.Equal(t, http.StatusOK, st, string(body))
}

func verifyAdminGovernanceAndTelemetry(t *testing.T, admin *contractClient, orgID string) {
	t.Helper()

	// Quotas
	st, body := admin.do(http.MethodPut, "/admin/v1/quotas", map[string]any{
		"org_id":     orgID,
		"scope_type": "org",
		"scope_id":   orgID,
		"rpm_limit":  120,
		"tpm_limit":  50000,
	}, "")
	require.Equal(t, http.StatusOK, st, string(body))
	policyID := decodeJSONMap(t, body)["id"].(string)

	st, body = admin.do(http.MethodGet, "/admin/v1/quotas?org_id="+orgID, nil, "")
	require.Equal(t, http.StatusOK, st, string(body))

	st, body = admin.do(http.MethodDelete, "/admin/v1/quotas/"+policyID, nil, "")
	require.Equal(t, http.StatusOK, st, string(body))

	// Guardrails
	st, body = admin.do(http.MethodPost, "/admin/v1/organizations/"+orgID+"/guardrails", map[string]any{
		"mode":                    "enforce",
		"enable_prompt_injection": true,
		"prompt_injection_action": "block",
		"enable_pii_detection":    true,
		"pii_action":              "redact",
		"enable_secret_detection": true,
		"secret_action":           "block",
	}, "")
	require.Equal(t, http.StatusOK, st, string(body))

	st, body = admin.do(http.MethodGet, "/admin/v1/organizations/"+orgID+"/guardrails", nil, "")
	require.Equal(t, http.StatusOK, st, string(body))

	// Spend summary, audit logs, runtime config
	st, body = admin.do(http.MethodGet, "/admin/v1/spend/summary?org_id="+orgID, nil, "")
	require.Equal(t, http.StatusOK, st, string(body))

	st, body = admin.do(http.MethodGet, "/admin/v1/audit/logs?org_id="+orgID, nil, "")
	require.Equal(t, http.StatusOK, st, string(body))

	st, body = admin.do(http.MethodGet, "/admin/v1/config", nil, "")
	require.Equal(t, http.StatusOK, st, string(body))
}

func verifyAdminMCPAndA2ACRUD(t *testing.T, admin *contractClient, orgID string) {
	t.Helper()

	// MCP servers CRUD
	st, body := admin.do(http.MethodPost, "/admin/v1/mcp/servers", map[string]any{
		"org_id":           orgID,
		"name":             "Contract MCP Server",
		"slug":             "contract-mcp-srv",
		"protocol_version": "2026-07-28",
		"transport_type":   "streamable_http",
		"endpoint_url":     "http://127.0.0.1:19090/mcp",
		"auth_type":        "none",
	}, "")
	require.Equal(t, http.StatusCreated, st, string(body))
	createdSrv := decodeJSONMap(t, body)["server"].(map[string]any)
	serverID := createdSrv["id"].(string)

	st, body = admin.do(http.MethodGet, "/admin/v1/mcp/servers?org_id="+orgID, nil, "")
	require.Equal(t, http.StatusOK, st, string(body))

	st, body = admin.do(http.MethodPut, "/admin/v1/mcp/servers/"+serverID, map[string]any{
		"org_id":           orgID,
		"name":             "Contract MCP Server Updated",
		"slug":             "contract-mcp-srv",
		"protocol_version": "2025-11-25",
		"transport_type":   "streamable_http",
		"endpoint_url":     "http://127.0.0.1:19090/mcp",
		"auth_type":        "none",
	}, "")
	require.Equal(t, http.StatusOK, st, string(body))

	// A2A agents CRUD
	st, body = admin.do(http.MethodPost, "/admin/v1/a2a/agents", map[string]any{
		"org_id":               orgID,
		"name":                 "Contract Admin A2A Agent",
		"slug":                 "contract-admin-agent",
		"endpoint_url":         "http://127.0.0.1:19091",
		"task_visibility_mode": "key_strict",
		"auth_type":            "none",
		"is_public":            false,
	}, "")
	require.Equal(t, http.StatusCreated, st, string(body))
	createdAgent := decodeJSONMap(t, body)["agent"].(map[string]any)
	agentID := createdAgent["id"].(string)

	st, body = admin.do(http.MethodGet, "/admin/v1/a2a/agents?org_id="+orgID, nil, "")
	require.Equal(t, http.StatusOK, st, string(body))

	st, body = admin.do(http.MethodGet, "/admin/v1/a2a/agents/"+agentID, nil, "")
	require.Equal(t, http.StatusOK, st, string(body))
}

func verifyAuthContractEndpoints(t *testing.T, handler http.Handler, gwValidator *specValidator, adminKey string) {
	t.Helper()

	anon := &contractClient{t: t, handler: handler, validator: gwValidator}
	st, body := anon.do(http.MethodGet, "/auth/sso/providers", nil, "")
	require.Equal(t, http.StatusOK, st, string(body))

	admin := &contractClient{
		t:         t,
		handler:   handler,
		validator: gwValidator,
		headers:   map[string]string{"Authorization": "Bearer " + adminKey},
	}
	st, body = admin.do(http.MethodGet, "/auth/me", nil, "")
	require.Equal(t, http.StatusOK, st, string(body))

	st, body = admin.do(http.MethodPost, "/auth/logout", nil, "")
	require.Equal(t, http.StatusOK, st, string(body))
}

func verifyGatewayErrorEnvelopes(t *testing.T, gw *server.GatewayServer, gwValidator *specValidator, adminKey, orgID string) {
	t.Helper()

	// 400 Bad Request (valid schema shape rejected by handler domain validation)
	admin := &contractClient{
		t:         t,
		handler:   gw.Handler(),
		validator: gwValidator,
		headers:   map[string]string{"Authorization": "Bearer " + adminKey},
	}
	st, body := admin.do(http.MethodPost, "/admin/v1/teams", map[string]any{
		"org_id":             orgID,
		"name":               "bad-soft-budget",
		"soft_budget_micros": -1,
	}, "")
	require.Equal(t, http.StatusBadRequest, st, string(body))

	// 401 Unauthorized
	anon := &contractClient{t: t, handler: gw.Handler(), validator: gwValidator}
	st, body = anon.do(http.MethodGet, "/admin/v1/organizations", nil, "")
	require.Equal(t, http.StatusUnauthorized, st, string(body))

	// 403 Forbidden (developer llm_api key attempting admin control plane)
	devKey, err := gw.AuthService().IssueVirtualKey(context.Background(), &domain.VirtualKey{
		OrgID:   orgID,
		Name:    "cp-dev-forbidden",
		Role:    domain.RoleDeveloper,
		KeyType: domain.KeyTypeLLMAPI,
	})
	require.NoError(t, err)
	devClient := &contractClient{
		t:         t,
		handler:   gw.Handler(),
		validator: gwValidator,
		headers:   map[string]string{"Authorization": "Bearer " + devKey.RawKey},
	}
	st, body = devClient.do(http.MethodGet, "/admin/v1/config", nil, "")
	require.Equal(t, http.StatusForbidden, st, string(body))

	// 404 Not Found
	st, body = admin.do(http.MethodGet, "/admin/v1/keys/nonexistent-contract-key-id", nil, "")
	require.Equal(t, http.StatusNotFound, st, string(body))
}

func TestProtocol_MCP_A2A_SCIM_OpenAPIContract(t *testing.T) {
	mcpValidator := loadSpecValidator(t, filepath.Join("docs", "openapi", "mcp.openapi.yaml"))
	a2aValidator := loadSpecValidator(t, filepath.Join("docs", "openapi", "a2a.openapi.yaml"))
	scimValidator := loadSpecValidator(t, filepath.Join("docs", "openapi", "scim.openapi.yaml"))

	gw, repo, adminKey := newContractTestServer(t)
	ctx := context.Background()
	org := &domain.Organization{ID: "org-proto-contract", Name: "ProtoContractOrg", Slug: "proto-contract-org", IsActive: true}
	require.NoError(t, repo.CreateOrganization(ctx, org))

	vk, err := gw.AuthService().IssueVirtualKey(ctx, &domain.VirtualKey{
		OrgID:            org.ID,
		Name:             "proto-contract-vk",
		Role:             domain.RoleDeveloper,
		AllowedA2AAgents: []string{"contract-agent"},
	})
	require.NoError(t, err)

	t.Run("MCP", func(t *testing.T) {
		mcpClient := &contractClient{
			t:         t,
			handler:   gw.Handler(),
			validator: mcpValidator,
			headers:   map[string]string{"Authorization": "Bearer " + vk.RawKey},
		}
		st, body := mcpClient.do(http.MethodGet, "/mcp-rest/tools/list", nil, "")
		require.Equal(t, http.StatusOK, st, string(body))

		st, body = mcpClient.do(http.MethodGet, "/v1/goroute/mcp/registry", nil, "")
		require.Equal(t, http.StatusOK, st, string(body))
	})

	t.Run("A2A", func(t *testing.T) {
		require.NoError(t, repo.CreateA2AAgent(ctx, &domain.A2AAgent{
			ID:                 "a2a-contract-agent-1",
			OrgID:              org.ID,
			Name:               "Contract Agent",
			Slug:               "contract-agent",
			EndpointURL:        "http://127.0.0.1:19999",
			TaskVisibilityMode: "key_strict",
			IsPublic:           true,
			IsActive:           true,
		}))

		anonA2A := &contractClient{t: t, handler: gw.Handler(), validator: a2aValidator}
		st, body := anonA2A.do(http.MethodGet, "/.well-known/agent-card.json", nil, "")
		require.Equal(t, http.StatusOK, st, string(body))

		vkA2A := &contractClient{
			t:         t,
			handler:   gw.Handler(),
			validator: a2aValidator,
			headers:   map[string]string{"Authorization": "Bearer " + vk.RawKey},
		}
		st, body = vkA2A.do(http.MethodGet, "/a2a/v1/agents/contract-agent/tasks", nil, "")
		require.Equal(t, http.StatusOK, st, string(body))
	})

	t.Run("SCIM", func(t *testing.T) {
		verifySCIMContractCRUD(t, gw.Handler(), scimValidator, adminKey, org.ID)
	})
}

func verifySCIMContractCRUD(t *testing.T, handler http.Handler, scimValidator *specValidator, adminKey, orgID string) {
	t.Helper()
	scimCT := "application/scim+json"
	scim := &contractClient{
		t:         t,
		handler:   handler,
		validator: scimValidator,
		headers:   map[string]string{"Authorization": "Bearer " + adminKey},
	}

	// Users CRUD
	st, body := scim.do(http.MethodPost, "/scim/v2/Users?org_id="+orgID, map[string]any{
		"schemas":     []string{"urn:ietf:params:scim:schemas:core:2.0:User"},
		"externalId":  "ext-scim-1",
		"userName":    "scim.user@contract.example",
		"displayName": "SCIM Contract User",
		"active":      true,
		"emails":      []map[string]any{{"value": "scim.user@contract.example", "primary": true}},
	}, scimCT)
	require.Equal(t, http.StatusCreated, st, string(body))
	userID := decodeJSONMap(t, body)["id"].(string)

	st, body = scim.do(http.MethodGet, "/scim/v2/Users?org_id="+orgID, nil, "")
	require.Equal(t, http.StatusOK, st, string(body))

	st, body = scim.do(http.MethodGet, "/scim/v2/Users/"+userID+"?org_id="+orgID, nil, "")
	require.Equal(t, http.StatusOK, st, string(body))

	st, body = scim.do(http.MethodPut, "/scim/v2/Users/"+userID+"?org_id="+orgID, map[string]any{
		"schemas":     []string{"urn:ietf:params:scim:schemas:core:2.0:User"},
		"externalId":  "ext-scim-1",
		"userName":    "scim.user@contract.example",
		"displayName": "SCIM Contract User Replaced",
		"active":      true,
	}, scimCT)
	require.Equal(t, http.StatusOK, st, string(body))

	st, body = scim.do(http.MethodPatch, "/scim/v2/Users/"+userID+"?org_id="+orgID, map[string]any{
		"schemas": []string{"urn:ietf:params:scim:api:messages:2.0:PatchOp"},
		"Operations": []map[string]any{
			{"op": "replace", "path": "displayName", "value": "SCIM Contract User Patched"},
		},
	}, scimCT)
	require.Equal(t, http.StatusOK, st, string(body))

	// Groups CRUD
	st, body = scim.do(http.MethodPost, "/scim/v2/Groups?org_id="+orgID, map[string]any{
		"schemas":     []string{"urn:ietf:params:scim:schemas:core:2.0:Group"},
		"displayName": "SCIM Engineering",
		"members":     []map[string]any{{"value": userID}},
	}, scimCT)
	require.Equal(t, http.StatusCreated, st, string(body))
	groupID := decodeJSONMap(t, body)["id"].(string)

	st, body = scim.do(http.MethodGet, "/scim/v2/Groups?org_id="+orgID, nil, "")
	require.Equal(t, http.StatusOK, st, string(body))

	st, body = scim.do(http.MethodGet, "/scim/v2/Groups/"+groupID+"?org_id="+orgID, nil, "")
	require.Equal(t, http.StatusOK, st, string(body))

	st, body = scim.do(http.MethodPut, "/scim/v2/Groups/"+groupID+"?org_id="+orgID, map[string]any{
		"schemas":     []string{"urn:ietf:params:scim:schemas:core:2.0:Group"},
		"displayName": "SCIM Platform",
		"members":     []map[string]any{{"value": userID}},
	}, scimCT)
	require.Equal(t, http.StatusOK, st, string(body))

	st, body = scim.do(http.MethodPatch, "/scim/v2/Groups/"+groupID+"?org_id="+orgID, map[string]any{
		"schemas": []string{"urn:ietf:params:scim:api:messages:2.0:PatchOp"},
		"Operations": []map[string]any{
			{"op": "replace", "path": "displayName", "value": "SCIM Platform Updated"},
		},
	}, scimCT)
	require.Equal(t, http.StatusOK, st, string(body))

	st, body = scim.do(http.MethodDelete, "/scim/v2/Groups/"+groupID+"?org_id="+orgID, nil, "")
	require.Equal(t, http.StatusNoContent, st, string(body))

	st, body = scim.do(http.MethodDelete, "/scim/v2/Users/"+userID+"?org_id="+orgID, nil, "")
	require.Equal(t, http.StatusNoContent, st, string(body))

	// SCIM Error Envelopes (401, 404)
	anonSCIM := &contractClient{t: t, handler: handler, validator: scimValidator}
	st, body = anonSCIM.do(http.MethodGet, "/scim/v2/Users", nil, "")
	require.Equal(t, http.StatusUnauthorized, st, string(body))

	st, body = scim.do(http.MethodGet, "/scim/v2/Users/nonexistent-scim-user?org_id="+orgID, nil, "")
	require.Equal(t, http.StatusNotFound, st, string(body))
}
