package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/google/uuid"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/guardrails"
	"github.com/goroute-ai/ai-gateway-go/internal/security/network"
)

// maxAdminMCPSyncResponseBytes bounds the fallback upstream MCP sync response
// decoded into memory so an oversized upstream cannot exhaust gateway memory.
const maxAdminMCPSyncResponseBytes = 16 << 20

// SyncServerResult summarizes a completed upstream MCP tools/list sync.
type SyncServerResult struct {
	ServerID      string
	ConfigVersion int64
	Tools         []*domain.MCPTool
}

// SyncServer queries an upstream MCP server for tools/list, scans discovered tools for
// anti-tool-poisoning and hash pinning, persists them, and increments ConfigVersion.
func (s *AdminService) SyncServer(ctx context.Context, serverID string, authorize AdminAuthorizer) (*SyncServerResult, error) {
	if serverID == "" {
		return nil, &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       mcpErrMissingServerID,
			Message:    "serverID URL parameter is required",
		}
	}

	server, err := s.store.GetMCPServer(ctx, serverID)
	if err != nil || server == nil {
		return nil, &domain.GatewayError{
			StatusCode: http.StatusNotFound,
			Type:       domain.ErrorTypeNotFound,
			Code:       mcpErrServerNotFound,
			Message:    fmt.Sprintf("MCP server %q not found", serverID),
		}
	}
	if _, err := authorize(server.OrgID, true); err != nil {
		return nil, err
	}

	jsonResp, err := s.fetchSyncToolsResponse(ctx, server)
	if err != nil {
		return nil, err
	}
	rawTools, err := extractSyncRawTools(jsonResp)
	if err != nil {
		return nil, err
	}
	discoveredTools, err := s.buildAndScanSyncedTools(server, rawTools)
	if err != nil {
		return nil, err
	}

	if err := s.store.UpsertMCPTools(ctx, server.ID, server.OrgID, discoveredTools); err != nil {
		return nil, &domain.GatewayError{
			StatusCode: http.StatusInternalServerError,
			Type:       domain.ErrorTypeServer,
			Code:       mcpErrStorage,
			Message:    "Failed to save discovered tools",
		}
	}

	server.ConfigVersion++
	server.UpdatedAt = time.Now().UTC()
	_ = s.store.UpdateMCPServer(ctx, server)

	s.recordAuditDiff(ctx, server.OrgID, "mcp_server.synced", "mcp_server", server.ID, map[string]any{
		"slug":           server.Slug,
		"config_version": server.ConfigVersion,
		"tools_count":    len(discoveredTools),
	}, nil, map[string]any{
		"server_id":      server.ID,
		"config_version": server.ConfigVersion,
		"tools_count":    len(discoveredTools),
	})

	return &SyncServerResult{
		ServerID:      server.ID,
		ConfigVersion: server.ConfigVersion,
		Tools:         discoveredTools,
	}, nil
}

func (s *AdminService) fetchSyncToolsResponse(ctx context.Context, server *domain.MCPServer) (*JSONRPCResponse, error) {
	netPolicy, err := network.NewPolicy(s.ssrfConfig)
	if err != nil {
		return nil, &domain.GatewayError{
			StatusCode: http.StatusInternalServerError,
			Type:       domain.ErrorTypeServer,
			Code:       "network_policy_error",
			Message:    "Failed to initialize outbound network policy",
		}
	}

	rpcReq := map[string]any{
		"jsonrpc": mcpJSONRPCVersion,
		"id":      "sync_" + uuid.NewString(),
		"method":  mcpMethodToolsList,
		"params":  map[string]any{},
	}
	reqBytes, _ := json.Marshal(rpcReq)

	if s.hub != nil && s.hub.Dispatcher() != nil {
		authCtx, authStrategy := s.hub.ResolveServerSyncAuth(ctx, server)
		jsonResp, _, dispatchErr := s.hub.Dispatcher().Dispatch(ctx, server, authStrategy, authCtx, reqBytes, nil)
		if dispatchErr != nil {
			return nil, &domain.GatewayError{
				StatusCode: http.StatusBadGateway,
				Type:       domain.ErrorTypeUpstream,
				Code:       "sync_network_error",
				Message:    fmt.Sprintf("Failed to reach upstream server: %v", dispatchErr),
			}
		}
		return jsonResp, nil
	}

	return s.fetchSyncToolsFallbackHTTP(ctx, netPolicy, server, reqBytes)
}

func (s *AdminService) fetchSyncToolsFallbackHTTP(ctx context.Context, netPolicy *network.Policy, server *domain.MCPServer, reqBytes []byte) (*JSONRPCResponse, error) {
	httpClient := network.NewHTTPClient(netPolicy)
	httpClient.Timeout = 15 * time.Second

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, server.EndpointURL, bytes.NewReader(reqBytes))
	if err != nil {
		return nil, &domain.GatewayError{
			StatusCode: http.StatusInternalServerError,
			Type:       domain.ErrorTypeServer,
			Code:       "request_creation_failed",
			Message:    "Failed to build upstream MCP sync request",
		}
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Accept", "application/json")

	decryptedStatic, decErr := DecryptStaticHeaders(s.vault, server.OrgID, server.ID, server.StaticHeaders)
	if decErr != nil {
		return nil, &domain.GatewayError{
			StatusCode: http.StatusInternalServerError,
			Type:       domain.ErrorTypeServer,
			Code:       "vault_decryption_error",
			Message:    "Failed to decrypt MCP static headers",
		}
	}
	for k, v := range decryptedStatic {
		httpReq.Header.Set(k, v)
	}

	resp, err := httpClient.Do(httpReq)
	if err != nil {
		return nil, &domain.GatewayError{
			StatusCode: http.StatusBadGateway,
			Type:       domain.ErrorTypeUpstream,
			Code:       "sync_network_error",
			Message:    fmt.Sprintf("Failed to reach upstream server: %v", err),
		}
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, &domain.GatewayError{
			StatusCode: http.StatusBadGateway,
			Type:       domain.ErrorTypeUpstream,
			Code:       "sync_upstream_rejected",
			Message:    fmt.Sprintf("Upstream returned HTTP %d: %s", resp.StatusCode, string(body)),
		}
	}

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxAdminMCPSyncResponseBytes+1))
	if err != nil {
		return nil, &domain.GatewayError{
			StatusCode: http.StatusBadGateway,
			Type:       domain.ErrorTypeUpstream,
			Code:       "sync_read_error",
			Message:    "Failed to read upstream JSON-RPC response: " + err.Error(),
		}
	}
	if len(respBody) > maxAdminMCPSyncResponseBytes {
		return nil, &domain.GatewayError{
			StatusCode: http.StatusBadGateway,
			Type:       domain.ErrorTypeUpstream,
			Code:       "sync_response_too_large",
			Message:    fmt.Sprintf("Upstream JSON-RPC response exceeds %d bytes", maxAdminMCPSyncResponseBytes),
		}
	}

	var parsedResp JSONRPCResponse
	if err := json.Unmarshal(respBody, &parsedResp); err != nil {
		return nil, &domain.GatewayError{
			StatusCode: http.StatusBadGateway,
			Type:       domain.ErrorTypeUpstream,
			Code:       "sync_invalid_json",
			Message:    "Failed to parse upstream JSON-RPC response: " + err.Error(),
		}
	}
	return &parsedResp, nil
}

func extractSyncRawTools(jsonResp *JSONRPCResponse) ([]any, error) {
	if jsonResp == nil {
		return nil, &domain.GatewayError{
			StatusCode: http.StatusBadGateway,
			Type:       domain.ErrorTypeUpstream,
			Code:       "sync_empty_response",
			Message:    "Empty response received from upstream server",
		}
	}
	if jsonResp.Error != nil {
		return nil, &domain.GatewayError{
			StatusCode: http.StatusBadGateway,
			Type:       domain.ErrorTypeUpstream,
			Code:       "sync_upstream_error",
			Message:    jsonResp.Error.Message,
		}
	}

	resultMap, ok := jsonResp.Result.(map[string]any)
	if !ok {
		return nil, &domain.GatewayError{
			StatusCode: http.StatusBadGateway,
			Type:       domain.ErrorTypeUpstream,
			Code:       "sync_missing_result",
			Message:    "Expected JSON-RPC result object with tools array",
		}
	}
	if rawTools, ok := resultMap["tools"].([]any); ok {
		return rawTools, nil
	}
	if mapTools, ok := resultMap["tools"].([]map[string]any); ok {
		rawTools := make([]any, 0, len(mapTools))
		for _, mt := range mapTools {
			rawTools = append(rawTools, mt)
		}
		return rawTools, nil
	}
	return []any{}, nil
}

func (s *AdminService) buildAndScanSyncedTools(server *domain.MCPServer, rawTools []any) ([]*domain.MCPTool, error) {
	var discoveredTools []*domain.MCPTool
	now := time.Now().UTC()
	for _, rawT := range rawTools {
		tMap, ok := rawT.(map[string]any)
		if !ok {
			continue
		}
		name, _ := tMap[mcpFieldName].(string)
		desc, _ := tMap["description"].(string)
		schema, _ := tMap["inputSchema"].(map[string]any)

		tool := &domain.MCPTool{
			ID:          "mcp_tool_" + uuid.NewString(),
			ServerID:    server.ID,
			OrgID:       server.OrgID,
			Name:        name,
			Description: desc,
			InputSchema: schema,
			ToolDefHash: guardrails.ComputeToolDefinitionHash(name, desc, schema),
			IsActive:    true,
			CreatedAt:   now,
			UpdatedAt:   now,
		}
		if err := s.scanAndVerifySyncedTool(server, tool); err != nil {
			return nil, err
		}
		discoveredTools = append(discoveredTools, tool)
	}
	return discoveredTools, nil
}

func (s *AdminService) scanAndVerifySyncedTool(server *domain.MCPServer, tool *domain.MCPTool) error {
	if s.guardrails != nil {
		if err := s.guardrails.ScanMCPToolDiscovery(tool); err != nil {
			return &domain.GatewayError{
				StatusCode: http.StatusForbidden,
				Type:       domain.ErrorTypePermission,
				Code:       "tool_poisoning_blocked",
				Message:    fmt.Sprintf("Tool %q blocked by security scanner: %v", tool.Name, err),
			}
		}
	}
	if server.PinnedToolHash == "" {
		return nil
	}
	if s.guardrails != nil {
		return s.guardrails.VerifyToolPinning(tool, server.PinnedToolHash)
	}
	if tool.ToolDefHash != server.PinnedToolHash {
		return &domain.GatewayError{
			StatusCode: http.StatusForbidden,
			Type:       domain.ErrorTypePermission,
			Code:       "tool_hash_mismatch",
			Message:    fmt.Sprintf("Tool %q definition hash (%s) does not match pinned security hash (%s)", tool.Name, tool.ToolDefHash, server.PinnedToolHash),
		}
	}
	return nil
}
