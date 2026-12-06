package server

import (
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/httpx"
	"github.com/goroute-ai/ai-gateway-go/internal/mcp"
	"github.com/goroute-ai/ai-gateway-go/internal/mcp/spec"
)

func (s *GatewayServer) requestMCPAdminAuthorizer(r *http.Request) mcp.AdminAuthorizer {
	return func(orgID string, write bool) (*domain.OperatorContext, error) {
		return s.checkAdminAuth(r, orgID, write)
	}
}

// handleAdminCreateMCPServer registers a new upstream MCP server.
func (s *GatewayServer) handleAdminCreateMCPServer(w http.ResponseWriter, r *http.Request) {
	var input mcp.CreateServerInput
	if err := decodeAdminJSON(w, r, &input); err != nil {
		httpx.WriteHTTPError(w, &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "invalid_json",
			Message:    "Invalid request payload: " + err.Error(),
		})
		return
	}
	if input.OrgID == "" {
		input.OrgID = resolveScopedOrgID(r, "")
	}

	server, err := s.mcpAdminService().CreateServer(r.Context(), input, s.requestMCPAdminAuthorizer(r))
	if err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		adminFieldStatus: "created",
		adminFieldServer: server,
	})
}

// handleAdminListMCPServers lists registered MCP servers for an organization.
func (s *GatewayServer) handleAdminListMCPServers(w http.ResponseWriter, r *http.Request) {
	orgID := resolveScopedOrgID(r, r.URL.Query().Get("org_id"))
	servers, err := s.mcpAdminService().ListServers(r.Context(), orgID, s.requestMCPAdminAuthorizer(r))
	if err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	page, total, limit, offset, ok := applyListPagination(w, r, servers)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"servers":       page,
		listFieldTotal:  total,
		listFieldLimit:  limit,
		listFieldOffset: offset,
	})
}

// handleAdminSyncMCPServer queries the upstream MCP server for its tools/list,
// validates each tool against the anti-tool-poisoning scanner, computes canonical tool hashes,
// and saves the discovered tools.
func (s *GatewayServer) handleAdminSyncMCPServer(w http.ResponseWriter, r *http.Request) {
	res, err := s.mcpAdminService().SyncServer(r.Context(), chi.URLParam(r, "serverID"), s.requestMCPAdminAuthorizer(r))
	if err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		adminFieldStatus: "synced",
		"server_id":      res.ServerID,
		"config_version": res.ConfigVersion,
		"tools_count":    len(res.Tools),
		"tools":          res.Tools,
	})
}

// handleAdminCreateMCPToolset creates a curated toolset.
func (s *GatewayServer) handleAdminCreateMCPToolset(w http.ResponseWriter, r *http.Request) {
	var input mcp.CreateToolsetInput
	if err := decodeAdminJSON(w, r, &input); err != nil {
		httpx.WriteHTTPError(w, &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "invalid_json",
			Message:    err.Error(),
		})
		return
	}
	if input.OrgID == "" {
		input.OrgID = resolveScopedOrgID(r, "")
	}

	ts, err := s.mcpAdminService().CreateToolset(r.Context(), input, s.requestMCPAdminAuthorizer(r))
	if err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		adminFieldStatus: "created",
		"toolset":        ts,
	})
}

// handleAdminListMCPToolsets lists toolsets for an organization.
func (s *GatewayServer) handleAdminListMCPToolsets(w http.ResponseWriter, r *http.Request) {
	orgID := resolveScopedOrgID(r, r.URL.Query().Get("org_id"))
	toolsets, err := s.mcpAdminService().ListToolsets(r.Context(), orgID, s.requestMCPAdminAuthorizer(r))
	if err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	page, total, limit, offset, ok := applyListPagination(w, r, toolsets)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"toolsets":      page,
		listFieldTotal:  total,
		listFieldLimit:  limit,
		listFieldOffset: offset,
	})
}

// handleAdminSetMCPUserCredential stores a Vault-encrypted per-user BYOK credential.
func (s *GatewayServer) handleAdminSetMCPUserCredential(w http.ResponseWriter, r *http.Request) {
	var input mcp.SetUserCredentialInput
	if err := decodeAdminJSON(w, r, &input); err != nil {
		httpx.WriteHTTPError(w, &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "invalid_json",
			Message:    err.Error(),
		})
		return
	}
	if input.OrgID == "" {
		input.OrgID = resolveScopedOrgID(r, "")
	}

	cred, err := s.mcpAdminService().SetUserCredential(r.Context(), input, s.requestMCPAdminAuthorizer(r))
	if err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		adminFieldStatus: "saved",
		"credential_id":  cred.ID,
	})
}

// handleAdminListMCPTools serves `GET /admin/v1/mcp/tools` for the Operator UI under Control Plane auth.
func (s *GatewayServer) handleAdminListMCPTools(w http.ResponseWriter, r *http.Request) {
	orgID := resolveScopedOrgID(r, r.URL.Query().Get("org_id"))
	serverSlug := strings.TrimSpace(r.URL.Query().Get("server_slug"))
	tools, err := s.mcpAdminService().ListTools(r.Context(), orgID, serverSlug, s.requestMCPAdminAuthorizer(r))
	if err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	page, total, limit, offset, ok := applyListPagination(w, r, tools)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"tools":         page,
		listFieldTotal:  total,
		listFieldLimit:  limit,
		listFieldOffset: offset,
	})
}

// handleAdminGetMCPSpec serves `GET /admin/v1/mcp/spec` returning the active UI-selected MCP release
// and full capability descriptors for every generated official MCP release.
func (s *GatewayServer) handleAdminGetMCPSpec(w http.ResponseWriter, r *http.Request) {
	settings, err := s.mcpAdminService().GetSpec(r.Context(), s.requestMCPAdminAuthorizer(r))
	if err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"active_protocol_version":  settings.ActiveProtocolVersion,
		"strict_schema_validation": settings.StrictSchemaValidation,
		"updated_by":               settings.UpdatedBy,
		"updated_at":               settings.UpdatedAt,
		"available_specs":          spec.SupportedSpecs(),
	})
}

// handleAdminUpdateMCPSpec serves `PUT /admin/v1/mcp/spec` switching the gateway-wide active MCP release from the Web UI.
func (s *GatewayServer) handleAdminUpdateMCPSpec(w http.ResponseWriter, r *http.Request) {
	var input mcp.UpdateSpecInput
	if gwErr := decodeAdminJSONStrict(w, r, &input); gwErr != nil {
		httpx.WriteHTTPError(w, gwErr)
		return
	}
	updated, err := s.mcpAdminService().UpdateSpec(r.Context(), input, s.requestMCPAdminAuthorizer(r))
	if err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		adminFieldStatus:           "updated",
		"active_protocol_version":  updated.ActiveProtocolVersion,
		"strict_schema_validation": updated.StrictSchemaValidation,
		"updated_by":               updated.UpdatedBy,
		"updated_at":               updated.UpdatedAt,
		"available_specs":          spec.SupportedSpecs(),
	})
}

// handleAdminUpdateMCPServer serves `PUT /admin/v1/mcp/servers/{serverID}` allowing per-server spec/transport edits from the Web UI.
func (s *GatewayServer) handleAdminUpdateMCPServer(w http.ResponseWriter, r *http.Request) {
	var input mcp.UpdateServerInput
	if err := decodeAdminJSON(w, r, &input); err != nil {
		httpx.WriteHTTPError(w, &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "invalid_json",
			Message:    "Invalid request payload: " + err.Error(),
		})
		return
	}
	server, err := s.mcpAdminService().UpdateServer(r.Context(), chi.URLParam(r, "serverID"), input, s.requestMCPAdminAuthorizer(r))
	if err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		adminFieldStatus: "updated",
		adminFieldServer: server,
	})
}
