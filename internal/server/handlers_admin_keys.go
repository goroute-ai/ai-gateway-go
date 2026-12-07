package server

import (
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/goroute-ai/ai-gateway-go/internal/auth"
	"github.com/goroute-ai/ai-gateway-go/internal/controlplane"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/httpx"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

func (s *GatewayServer) handleAdminIssueKey(w http.ResponseWriter, r *http.Request) {
	var payload struct {
		domain.VirtualKey
		AllowedEndpoints  optionalStringSlice `json:"allowed_endpoints"`
		AllowedMCPServers optionalStringSlice `json:"allowed_mcp_servers"`
		AllowedA2AAgents  optionalStringSlice `json:"allowed_a2a_agents"`
		AllowedClientApps optionalStringSlice `json:"allowed_client_apps"`
	}
	if err := decodeAdminJSON(w, r, &payload); err != nil {
		httpx.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Message: err.Error()})
		return
	}
	req := payload.VirtualKey
	issueOpts := auth.IssueVirtualKeyOptions{}
	if payload.AllowedEndpoints.Set {
		req.AllowedEndpoints = payload.AllowedEndpoints.Value
	} else {
		req.AllowedEndpoints = nil
	}
	if payload.AllowedMCPServers.Set {
		req.AllowedMCPServers = payload.AllowedMCPServers.Value
		issueOpts.InheritMCPServers = payload.AllowedMCPServers.Value == nil
	}
	if payload.AllowedA2AAgents.Set {
		req.AllowedA2AAgents = payload.AllowedA2AAgents.Value
		issueOpts.InheritA2AAgents = payload.AllowedA2AAgents.Value == nil
	}
	if payload.AllowedClientApps.Set {
		req.AllowedClientApps = payload.AllowedClientApps.Value
		issueOpts.InheritClientApps = payload.AllowedClientApps.Value == nil
	}
	req.OrgID = resolveScopedOrgID(r, req.OrgID)

	vk, err := s.keyService().IssueKey(r.Context(), controlplane.IssueKeyInput{
		Key:       req,
		IssueOpts: issueOpts,
		Authorize: func(orgID, teamID string) (*domain.OperatorContext, error) {
			return s.checkTeamAdminAuth(r, orgID, teamID, true)
		},
	})
	if err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, vk)
}

func (s *GatewayServer) handleAdminListKeys(w http.ResponseWriter, r *http.Request) {
	orgID := resolveScopedOrgID(r, r.URL.Query().Get("org_id"))
	teamID := resolveScopedTeamID(r, r.URL.Query().Get("team_id"))
	if _, ok := s.authorizeTeamAdmin(w, r, orgID, teamID, false); !ok {
		return
	}
	limit, offset, pagErr := parseListPagination(r)
	if pagErr != nil {
		writePaginationError(w, pagErr)
		return
	}
	keys, total, prePaginated, err := s.keyService().ListKeys(r.Context(), storage.VirtualKeyFilter{
		OrgID:     orgID,
		Status:    strings.TrimSpace(r.URL.Query().Get(adminFieldStatus)),
		TeamID:    teamID,
		UserID:    strings.TrimSpace(r.URL.Query().Get("user_id")),
		ProjectID: strings.TrimSpace(r.URL.Query().Get("project_id")),
		Search:    strings.TrimSpace(r.URL.Query().Get("search")),
		Limit:     limit,
		Offset:    offset,
	})
	if err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	if prePaginated {
		writePaginatedList(w, keys, total, limit, offset)
		return
	}
	page, totalCount := paginateSlice(keys, limit, offset)
	writePaginatedList(w, page, totalCount, limit, offset)
}

func (s *GatewayServer) handleAdminRevokeKey(w http.ResponseWriter, r *http.Request) {
	keyID := chi.URLParam(r, "keyID")
	vk, err := s.keyService().GetKeyByID(r.Context(), keyID)
	if err != nil {
		if _, ok := s.authorizeTeamAdmin(w, r, resolveScopedOrgID(r, r.URL.Query().Get("org_id")), resolveScopedTeamID(r, r.URL.Query().Get("team_id")), true); !ok {
			return
		}
		writeStorageLookupError(w, err, "key_not_found", "Virtual key not found")
		return
	}
	op, ok := s.authorizeTeamAdmin(w, r, vk.OrgID, vk.TeamID, true)
	if !ok {
		return
	}
	if !verifyExplicitOrgMatch(w, r, vk.OrgID, nil) {
		return
	}
	actorID, err := s.keyService().RevokeKey(r.Context(), op, vk)
	if err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{adminFieldStatus: "revoked", "id": keyID, "revoked_by": actorID})
}
