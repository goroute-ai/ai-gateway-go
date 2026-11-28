package server_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/server"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSecurityAuditFixes_MCPStaticHeaders_GuardrailsConfigAndID_HeadersAndConfigRedaction(t *testing.T) {
	ctx := context.Background()
	repo := storage.NewMemoryRepository()
	cfg := config.Default()
	cfg.Auth.MasterAdminKey = "sk-master-security-audit-" + strings.Repeat("0", 10)
	cfg.Auth.MasterEncryptionKey = strings.Repeat("01", 32)
	cfg.Security.Network.OutboundSSRF.AllowLoopbackHTTP = true
	cfg.Storage.RedisAddr = "redis://default:super-secret-redis-pass@127.0.0.1:6379/0"
	cfg.Cache.RedisAddrs = []string{"redis://user:cluster-pass@10.0.0.2:6379"}

	srv, err := server.New(cfg, repo, nil, nil)
	require.NoError(t, err)

	require.NoError(t, repo.CreateOrganization(ctx, &domain.Organization{ID: "org_a", Name: "Org A", IsActive: true}))
	require.NoError(t, repo.CreateOrganization(ctx, &domain.Organization{ID: "org_b", Name: "Org B", IsActive: true}))

	orgAAdmin, err := srv.AuthService().IssueVirtualKey(ctx, &domain.VirtualKey{
		OrgID:   "org_a",
		Name:    "org-a-admin",
		Role:    domain.RoleOrgAdmin,
		KeyType: domain.KeyTypeManagement,
	})
	require.NoError(t, err)
	orgAViewer, err := srv.AuthService().IssueVirtualKey(ctx, &domain.VirtualKey{
		OrgID:   "org_a",
		Name:    "org-a-viewer",
		Role:    domain.RoleOrgViewer,
		KeyType: domain.KeyTypeReadOnly,
	})
	require.NoError(t, err)
	orgBAdmin, err := srv.AuthService().IssueVirtualKey(ctx, &domain.VirtualKey{
		OrgID:   "org_b",
		Name:    "org-b-admin",
		Role:    domain.RoleOrgAdmin,
		KeyType: domain.KeyTypeManagement,
	})
	require.NoError(t, err)

	// 1. SEC-06: org_admin blocked from registering custom URLs when AllowLoopbackHTTP is active
	recMCPSSRF := doAdminJSONRequest(t, srv.Handler(), http.MethodPost, "/admin/v1/mcp/servers", orgAAdmin.RawKey, map[string]any{
		"org_id":       "org_a",
		"name":         "Local Probe",
		"slug":         "local-probe",
		"endpoint_url": "http://127.0.0.1:11434/mcp",
		"auth_type":    "none",
	})
	assert.Equal(t, http.StatusForbidden, recMCPSSRF.Code, recMCPSSRF.Body.String())

	recA2ASSRF := doAdminJSONRequest(t, srv.Handler(), http.MethodPost, "/admin/v1/a2a/agents", orgAAdmin.RawKey, map[string]any{
		"org_id":       "org_a",
		"name":         "Local Agent",
		"slug":         "local-agent",
		"endpoint_url": "http://127.0.0.1:11434/a2a",
	})
	assert.Equal(t, http.StatusForbidden, recA2ASSRF.Code, recA2ASSRF.Body.String())

	recGrSSRF := doAdminJSONRequest(t, srv.Handler(), http.MethodPost, "/admin/v1/organizations/org_a/guardrail-definitions", orgAAdmin.RawKey, map[string]any{
		"name":     "local-gr",
		"provider": "generic_http",
		"config":   map[string]any{"url": "http://127.0.0.1:11434/check"},
	})
	assert.Equal(t, http.StatusForbidden, recGrSSRF.Code, recGrSSRF.Body.String())

	// 2. SEC-07: MCPServer.StaticHeaders rejects reserved headers, redacts in API responses & audit logs
	recBadHdr := doAdminJSONRequest(t, srv.Handler(), http.MethodPost, "/admin/v1/mcp/servers", cfg.Auth.MasterAdminKey, map[string]any{
		"org_id":         "org_a",
		"name":           "Bad Hdr",
		"slug":           "bad-hdr",
		"endpoint_url":   "https://mcp.example.com/rpc",
		"auth_type":      "none",
		"static_headers": map[string]string{"Host": "spoofed.internal"},
	})
	assert.Equal(t, http.StatusBadRequest, recBadHdr.Code, recBadHdr.Body.String())

	recGoodMCP := doAdminJSONRequest(t, srv.Handler(), http.MethodPost, "/admin/v1/mcp/servers", cfg.Auth.MasterAdminKey, map[string]any{
		"org_id":         "org_a",
		"name":           "Good MCP",
		"slug":           "good-mcp",
		"endpoint_url":   "https://mcp.example.com/rpc",
		"auth_type":      "none",
		"static_headers": map[string]string{"X-Custom-Secret": "plain-mcp-secret-value"},
	})
	require.Equal(t, http.StatusCreated, recGoodMCP.Code, recGoodMCP.Body.String())
	assert.NotContains(t, recGoodMCP.Body.String(), "plain-mcp-secret-value")
	assert.Contains(t, recGoodMCP.Body.String(), "[REDACTED]")

	// Viewer listing MCP servers must not see plaintext static_headers
	recListMCP := doAdminJSONRequest(t, srv.Handler(), http.MethodGet, "/admin/v1/mcp/servers?org_id=org_a", orgAViewer.RawKey, nil)
	require.Equal(t, http.StatusOK, recListMCP.Code)
	assert.NotContains(t, recListMCP.Body.String(), "plain-mcp-secret-value")

	// Audit log must also redact static_headers
	logs, err := repo.ListAuditLogs(ctx, "org_a", 20)
	require.NoError(t, err)
	for _, entry := range logs {
		raw, _ := json.Marshal(entry)
		assert.NotContains(t, string(raw), "plain-mcp-secret-value", "audit log leaked static_headers")
	}

	// 3. SEC-08 & SEC-12: Guardrail definition rejects secrets in config & ignores caller-supplied ID
	recSecCfg := doAdminJSONRequest(t, srv.Handler(), http.MethodPost, "/admin/v1/organizations/org_a/guardrail-definitions", cfg.Auth.MasterAdminKey, map[string]any{
		"name":     "secret-in-cfg",
		"provider": "generic_http",
		"config": map[string]any{
			"url":          "https://guard.example.com/eval",
			"bearer_token": "leaked-token",
		},
	})
	assert.Equal(t, http.StatusBadRequest, recSecCfg.Code, recSecCfg.Body.String())

	recGrA := doAdminJSONRequest(t, srv.Handler(), http.MethodPost, "/admin/v1/organizations/org_a/guardrail-definitions", cfg.Auth.MasterAdminKey, map[string]any{
		"id":       "custom-caller-id",
		"name":     "org-a-guard",
		"provider": "generic_http",
		"config":   map[string]any{"url": "https://guard.example.com/eval"},
	})
	require.Equal(t, http.StatusCreated, recGrA.Code, recGrA.Body.String())
	var grAResp struct {
		ID string `json:"id"`
	}
	require.NoError(t, json.Unmarshal(recGrA.Body.Bytes(), &grAResp))
	assert.NotEqual(t, "custom-caller-id", grAResp.ID)
	assert.True(t, strings.HasPrefix(grAResp.ID, "gr_"))

	// Org B passing Org A's ID must NOT overwrite Org A's guardrail
	recGrB := doAdminJSONRequest(t, srv.Handler(), http.MethodPost, "/admin/v1/organizations/org_b/guardrail-definitions", orgBAdmin.RawKey, map[string]any{
		"id":       grAResp.ID,
		"name":     "hijack",
		"provider": "generic_http",
	})
	require.Equal(t, http.StatusCreated, recGrB.Code, recGrB.Body.String())
	origDef, err := repo.GetGuardrailDefinition(ctx, grAResp.ID)
	require.NoError(t, err)
	assert.Equal(t, "org_a", origDef.OrgID)
	assert.Equal(t, "org-a-guard", origDef.Name)

	// 4. SEC-16 & SEC-17 #4, #6: no-store on /v1/key/info, Permissions-Policy, Redis password redaction
	reqKeyInfo := httptest.NewRequest(http.MethodGet, "/v1/key/info", nil)
	reqKeyInfo.Header.Set("Authorization", "Bearer "+orgAAdmin.RawKey)
	recKeyInfo := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recKeyInfo, reqKeyInfo)
	assert.Equal(t, "no-store", recKeyInfo.Header().Get("Cache-Control"))
	assert.Contains(t, recKeyInfo.Header().Get("Permissions-Policy"), "geolocation=()")

	recCfg := doAdminJSONRequest(t, srv.Handler(), http.MethodGet, "/admin/v1/config", cfg.Auth.MasterAdminKey, nil)
	require.Equal(t, http.StatusOK, recCfg.Code)
	assert.NotContains(t, recCfg.Body.String(), "super-secret-redis-pass")
	assert.NotContains(t, recCfg.Body.String(), "cluster-pass")

	// 5. SEC-06 follow-up: guardrail api_base, secrets.url, nested config URLs, and MCP two-step stdio -> streamable_http bypass
	recGrAPIBase := doAdminJSONRequest(t, srv.Handler(), http.MethodPost, "/admin/v1/organizations/org_a/guardrail-definitions", orgAAdmin.RawKey, map[string]any{
		"name":     "local-api-base",
		"provider": "generic_http",
		"config":   map[string]any{"api_base": "http://127.0.0.1:11434/check"},
	})
	assert.Equal(t, http.StatusForbidden, recGrAPIBase.Code, recGrAPIBase.Body.String())

	recGrSecretURL := doAdminJSONRequest(t, srv.Handler(), http.MethodPost, "/admin/v1/organizations/org_a/guardrail-definitions", orgAAdmin.RawKey, map[string]any{
		"name":     "local-secret-url",
		"provider": "generic_http",
		"secrets":  map[string]any{"url": "http://127.0.0.1:11434/check"},
	})
	assert.Equal(t, http.StatusForbidden, recGrSecretURL.Code, recGrSecretURL.Body.String())

	recNestedSecret := doAdminJSONRequest(t, srv.Handler(), http.MethodPost, "/admin/v1/organizations/org_a/guardrail-definitions", cfg.Auth.MasterAdminKey, map[string]any{
		"name":     "nested-secret-cfg",
		"provider": "generic_http",
		"config": map[string]any{
			"nested": map[string]any{
				"x-vault-token": "hvs.nested-secret",
			},
		},
	})
	assert.Equal(t, http.StatusBadRequest, recNestedSecret.Code, recNestedSecret.Body.String())

	recSecretHdr := doAdminJSONRequest(t, srv.Handler(), http.MethodPost, "/admin/v1/organizations/org_a/guardrail-definitions", cfg.Auth.MasterAdminKey, map[string]any{
		"name":     "secret-hdr-cfg",
		"provider": "generic_http",
		"config": map[string]any{
			"headers": map[string]any{
				"Cookie": "session=abc",
			},
		},
	})
	assert.Equal(t, http.StatusBadRequest, recSecretHdr.Code, recSecretHdr.Body.String())

	// Two-step MCP bypass: create as stdio with loopback URL, then flip transport_type to streamable_http without endpoint_url
	recStdioCreate := doAdminJSONRequest(t, srv.Handler(), http.MethodPost, "/admin/v1/mcp/servers", orgAAdmin.RawKey, map[string]any{
		"org_id":         "org_a",
		"name":           "Stdio Step1",
		"slug":           "stdio-step1",
		"transport_type": "stdio",
		"endpoint_url":   "http://127.0.0.1:11434/mcp",
		"auth_type":      "none",
	})
	require.Equal(t, http.StatusCreated, recStdioCreate.Code, recStdioCreate.Body.String())
	var stdioResp struct {
		ID     string `json:"id"`
		Server struct {
			ID string `json:"id"`
		} `json:"server"`
	}
	require.NoError(t, json.Unmarshal(recStdioCreate.Body.Bytes(), &stdioResp))
	stdioID := stdioResp.ID
	if stdioID == "" {
		stdioID = stdioResp.Server.ID
	}
	require.NotEmpty(t, stdioID, recStdioCreate.Body.String())

	recStdioFlip := doAdminJSONRequest(t, srv.Handler(), http.MethodPut, "/admin/v1/mcp/servers/"+stdioID, orgAAdmin.RawKey, map[string]any{
		"transport_type": "streamable_http",
	})
	assert.Equal(t, http.StatusForbidden, recStdioFlip.Code, recStdioFlip.Body.String())

	// 6. Round-2 SEC-12 & SEC-06 closures: nested [][]any secret rejection, GET response redaction, and stdio:// prefix rejection on non-stdio MCP
	recNestedSliceSecret := doAdminJSONRequest(t, srv.Handler(), http.MethodPost, "/admin/v1/organizations/org_a/guardrail-definitions", cfg.Auth.MasterAdminKey, map[string]any{
		"name":     "nested-slice-secret",
		"provider": "generic_http",
		"config": map[string]any{
			"matrix": []any{
				[]any{
					map[string]any{"api_key": "sk-nested-slice-plaintext"},
				},
			},
		},
	})
	assert.Equal(t, http.StatusBadRequest, recNestedSliceSecret.Code, recNestedSliceSecret.Body.String())

	recNestedSliceSecretURL := doAdminJSONRequest(t, srv.Handler(), http.MethodPost, "/admin/v1/organizations/org_a/guardrail-definitions", orgAAdmin.RawKey, map[string]any{
		"name":     "nested-slice-secret-url",
		"provider": "generic_http",
		"secrets": map[string]any{
			"targets": []any{
				[]any{
					map[string]any{"url": "http://127.0.0.1:11434/check"},
				},
			},
		},
	})
	assert.Equal(t, http.StatusForbidden, recNestedSliceSecretURL.Code, recNestedSliceSecretURL.Body.String())

	// Pre-existing/legacy DB record with secret inside nested []any must be redacted on GET
	require.NoError(t, repo.CreateGuardrailDefinition(ctx, &domain.GuardrailDefinition{
		ID:       "gr_legacy_nested_slice",
		OrgID:    "org_a",
		Name:     "legacy-nested",
		Provider: "generic_http",
		Enabled:  true,
		Config: map[string]any{
			"matrix": []any{
				[]any{
					map[string]any{"api_key": "sk-legacy-nested-secret-value"},
				},
			},
		},
	}))
	recGetLegacy := doAdminJSONRequest(t, srv.Handler(), http.MethodGet, "/admin/v1/guardrail-definitions/gr_legacy_nested_slice", orgAViewer.RawKey, nil)
	require.Equal(t, http.StatusOK, recGetLegacy.Code, recGetLegacy.Body.String())
	assert.NotContains(t, recGetLegacy.Body.String(), "sk-legacy-nested-secret-value")
	assert.Contains(t, recGetLegacy.Body.String(), "[REDACTED]")

	// Non-stdio MCP transport must reject stdio:// endpoint_url
	recBadStdioScheme := doAdminJSONRequest(t, srv.Handler(), http.MethodPost, "/admin/v1/mcp/servers", cfg.Auth.MasterAdminKey, map[string]any{
		"org_id":         "org_a",
		"name":           "Bad Scheme HTTP",
		"slug":           "bad-scheme-http",
		"transport_type": "streamable_http",
		"endpoint_url":   "stdio:///bin/echo",
		"auth_type":      "none",
	})
	assert.Equal(t, http.StatusBadRequest, recBadStdioScheme.Code, recBadStdioScheme.Body.String())
}
