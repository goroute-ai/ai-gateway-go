package mcp

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"github.com/goroute-ai/ai-gateway-go/internal/auth"
	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
)

// SetCustomAuthorizer attaches a post-authentication Authorizer evaluated on MCP tool calls.
func (h *Hub) SetCustomAuthorizer(authorizer auth.Authorizer) {
	if h == nil {
		return
	}
	h.customAuthorizer = authorizer
}

// SetScopedResourcePolicy configures authorization for scoped MCP resources/*, prompts/*,
// completion/*, and subscriptions/listen methods. Defaults to "deny_unless_wildcard".
func (h *Hub) SetScopedResourcePolicy(policy string) {
	if h == nil {
		return
	}
	h.scopedResourcePolicy = strings.ToLower(strings.TrimSpace(policy))
}

// SetMaxBatchSize sets the maximum JSON-RPC batch array length accepted by DispatchHTTP.
func (h *Hub) SetMaxBatchSize(limit int) {
	if h == nil {
		return
	}
	h.maxBatchSize = limit
}

func (h *Hub) effectiveMaxBatchSize() int {
	if h != nil && h.maxBatchSize > 0 {
		return h.maxBatchSize
	}
	return DefaultMaxBatchSize
}

func isScopedProtectedProtocolMethod(method string) bool {
	return strings.HasPrefix(method, "resources/") ||
		strings.HasPrefix(method, "prompts/") ||
		strings.HasPrefix(method, "completion/") ||
		method == "subscriptions/listen"
}

func (h *Hub) authorizeScopedProtocolMethod(
	ctx context.Context,
	idCtx *domain.IdentityContext,
	serverSlug, method string,
) error {
	if !isScopedProtectedProtocolMethod(method) {
		return nil
	}
	policy := config.MCPScopedResourcePolicyDenyUnlessWildcard
	if h != nil && h.scopedResourcePolicy != "" {
		policy = h.scopedResourcePolicy
	}
	if policy == config.MCPScopedResourcePolicyAllowServerScoped {
		return nil
	}
	if idCtx != nil && idCtx.AllowsScopedServerWildcard(serverSlug) {
		return nil
	}
	err := &domain.GatewayError{
		StatusCode: http.StatusForbidden,
		Type:       domain.ErrorTypePermission,
		Code:       "mcp_resource_restricted",
		Message:    fmt.Sprintf("caller is not authorized for scoped MCP method %q on server %q without wildcard MCP tool access", method, serverSlug),
	}
	h.recordAudit(ctx, idCtx, "mcp.rbac.denied", "mcp_method", serverSlug+"/"+method, map[string]any{
		"operation": method,
		"reason":    err.Message,
	})
	return err
}

// authorizeToolCall enforces 3-state AllowedMCPTools RBAC on MCP tool calls.
func (h *Hub) authorizeToolCall(
	ctx context.Context,
	idCtx *domain.IdentityContext,
	serverSlug, toolName string,
	auditDenial bool,
) error {
	if h.rbac != nil {
		if err := h.rbac.AuthorizeMCPTool(idCtx, serverSlug, toolName); err != nil {
			if auditDenial {
				h.recordAudit(ctx, idCtx, "mcp.rbac.denied", "mcp_tool", serverSlug+"/"+toolName, map[string]any{
					"operation": "tools/call",
					"tool_name": toolName,
					"reason":    err.Error(),
				})
			}
			return err
		}
	}
	return nil
}

// filterScopedToolsListResult returns a shallow copy of a tools/list JSON-RPC result with unauthorized
// tools removed, never mutating cached upstream responses in place.
func (h *Hub) filterScopedToolsListResult(
	ctx context.Context,
	idCtx *domain.IdentityContext,
	serverSlug string,
	result any,
) any {
	resMap, ok := result.(map[string]any)
	if !ok || resMap == nil {
		return result
	}
	rawTools, exists := resMap["tools"]
	if !exists || rawTools == nil {
		return result
	}

	var filtered []any
	switch list := rawTools.(type) {
	case []any:
		filtered = make([]any, 0, len(list))
		for _, item := range list {
			name := ""
			if m, ok := item.(map[string]any); ok {
				name, _ = m["name"].(string)
			}
			if name != "" && h.authorizeToolCall(ctx, idCtx, serverSlug, name, false) != nil {
				continue
			}
			filtered = append(filtered, item)
		}
	case []map[string]any:
		filtered = make([]any, 0, len(list))
		for _, m := range list {
			name, _ := m["name"].(string)
			if name != "" && h.authorizeToolCall(ctx, idCtx, serverSlug, name, false) != nil {
				continue
			}
			filtered = append(filtered, m)
		}
	default:
		return result
	}

	out := make(map[string]any, len(resMap))
	for k, v := range resMap {
		out[k] = v
	}
	out["tools"] = filtered
	return out
}
