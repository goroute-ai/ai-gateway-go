package server

import (
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/goroute-ai/ai-gateway-go/internal/controlplane"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/httpx"
)

func (s *GatewayServer) resolveAuthorizedProject(w http.ResponseWriter, r *http.Request, projectID string) (*domain.Project, *domain.OperatorContext, bool) {
	if projectID == "" {
		httpx.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: "missing_project_id", Message: "projectID is required"})
		return nil, nil, false
	}
	svc := s.projectService()
	if !svc.SupportsProjects() {
		httpx.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusNotImplemented, Type: domain.ErrorTypeServer, Code: "projects_unsupported", Message: "Configured storage repository does not support projects"})
		return nil, nil, false
	}
	existing, err := svc.GetProject(r.Context(), projectID)
	if err != nil || existing == nil {
		if _, ok := s.authorizeTeamAdmin(w, r, resolveScopedOrgID(r, r.URL.Query().Get("org_id")), resolveScopedTeamID(r, r.URL.Query().Get("team_id")), true); !ok {
			return nil, nil, false
		}
		httpx.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusNotFound, Type: domain.ErrorTypeNotFound, Code: "project_not_found", Message: "Project not found"})
		return nil, nil, false
	}
	op, ok := s.authorizeTeamAdmin(w, r, existing.OrgID, existing.TeamID, true)
	if !ok {
		return nil, nil, false
	}
	return existing, op, true
}

func (s *GatewayServer) resolveAuthorizedMembershipTeam(w http.ResponseWriter, r *http.Request, teamID string, write bool) (*domain.Team, *domain.OperatorContext, bool) {
	svc := s.projectService()
	if !svc.SupportsProjects() {
		httpx.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusNotImplemented, Type: domain.ErrorTypeServer, Code: "memberships_unsupported", Message: "Configured storage repository does not support team memberships"})
		return nil, nil, false
	}
	team, err := svc.GetTeam(r.Context(), teamID)
	if err != nil || team == nil {
		if _, ok := s.authorizeTeamAdmin(w, r, resolveScopedOrgID(r, r.URL.Query().Get("org_id")), teamID, write); !ok {
			return nil, nil, false
		}
		httpx.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusNotFound, Type: domain.ErrorTypeNotFound, Code: errCodeTeamNotFound, Message: errMsgTeamNotFound})
		return nil, nil, false
	}
	op, ok := s.authorizeTeamAdmin(w, r, team.OrgID, team.ID, write)
	if !ok {
		return nil, nil, false
	}
	return team, op, true
}

func (s *GatewayServer) handleAdminCreateProject(w http.ResponseWriter, r *http.Request) {
	var req controlplane.CreateProjectInput
	if err := decodeAdminJSON(w, r, &req); err != nil {
		httpx.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Message: err.Error()})
		return
	}
	orgID := resolveScopedOrgID(r, req.OrgID)
	teamID := resolveScopedTeamID(r, req.TeamID)
	if _, ok := s.authorizeTeamAdmin(w, r, orgID, teamID, true); !ok {
		return
	}
	proj, err := s.projectService().CreateProject(r.Context(), orgID, teamID, req)
	if err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, proj)
}

func (s *GatewayServer) handleAdminListProjects(w http.ResponseWriter, r *http.Request) {
	orgID := resolveScopedOrgID(r, r.URL.Query().Get("org_id"))
	teamID := resolveScopedTeamID(r, r.URL.Query().Get("team_id"))
	if _, ok := s.authorizeTeamAdmin(w, r, orgID, teamID, false); !ok {
		return
	}
	projects, err := s.projectService().ListProjects(r.Context(), orgID, teamID)
	if err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	page, total, limit, offset, ok := applyListPagination(w, r, projects)
	if !ok {
		return
	}
	writePaginatedList(w, page, total, limit, offset)
}

func (s *GatewayServer) handleAdminUpdateProject(w http.ResponseWriter, r *http.Request) {
	existing, op, ok := s.resolveAuthorizedProject(w, r, strings.TrimSpace(chi.URLParam(r, "projectID")))
	if !ok {
		return
	}
	var req controlplane.UpdateProjectInput
	if err := decodeAdminJSON(w, r, &req); err != nil {
		httpx.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Message: err.Error()})
		return
	}
	if !verifyExplicitOrgMatch(w, r, existing.OrgID, req.OrgID) {
		return
	}
	updated, err := s.projectService().UpdateProject(r.Context(), op, existing, req)
	if err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

func (s *GatewayServer) handleAdminDeleteProject(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxAdminRequestBodyBytes)
	projectID := strings.TrimSpace(chi.URLParam(r, "projectID"))
	existing, _, ok := s.resolveAuthorizedProject(w, r, projectID)
	if !ok || !verifyExplicitOrgMatch(w, r, existing.OrgID, nil) {
		return
	}
	if err := s.projectService().DeleteProject(r.Context(), existing); err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{adminFieldStatus: adminStatusDeleted, "id": projectID})
}

func (s *GatewayServer) handleAdminUpsertTeamMember(w http.ResponseWriter, r *http.Request) {
	teamID := strings.TrimSpace(chi.URLParam(r, "teamID"))
	if teamID == "" {
		httpx.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: "missing_team_id", Message: "teamID is required"})
		return
	}
	team, op, ok := s.resolveAuthorizedMembershipTeam(w, r, teamID, true)
	if !ok {
		return
	}
	var req controlplane.TeamMemberInput
	if err := decodeAdminJSON(w, r, &req); err != nil {
		httpx.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Message: err.Error()})
		return
	}
	if !verifyExplicitOrgMatch(w, r, team.OrgID, req.OrgID) {
		return
	}
	m, err := s.projectService().UpsertTeamMember(r.Context(), op, team, req)
	if err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, m)
}

func (s *GatewayServer) handleAdminListTeamMembers(w http.ResponseWriter, r *http.Request) {
	teamID := strings.TrimSpace(chi.URLParam(r, "teamID"))
	if teamID == "" {
		httpx.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: "missing_team_id", Message: "teamID is required"})
		return
	}
	team, _, ok := s.resolveAuthorizedMembershipTeam(w, r, teamID, false)
	if !ok || !verifyExplicitOrgMatch(w, r, team.OrgID, nil) {
		return
	}
	members, err := s.projectService().ListTeamMembers(r.Context(), team, strings.TrimSpace(r.URL.Query().Get(adminFieldUserID)))
	if err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	page, total, limit, offset, ok := applyListPagination(w, r, members)
	if !ok {
		return
	}
	writePaginatedList(w, page, total, limit, offset)
}

func (s *GatewayServer) handleAdminDeleteTeamMember(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxAdminRequestBodyBytes)
	teamID := strings.TrimSpace(chi.URLParam(r, "teamID"))
	userID := strings.TrimSpace(chi.URLParam(r, "userID"))
	if teamID == "" || userID == "" {
		httpx.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: "missing_team_or_user_id", Message: "teamID and userID are required"})
		return
	}
	team, _, ok := s.resolveAuthorizedMembershipTeam(w, r, teamID, true)
	if !ok || !verifyExplicitOrgMatch(w, r, team.OrgID, nil) {
		return
	}
	if err := s.projectService().DeleteTeamMember(r.Context(), team, userID); err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		adminFieldStatus: adminStatusDeleted,
		"id":             userID,
		adminFieldTeamID: team.ID,
		adminFieldUserID: userID,
	})
}

func (s *GatewayServer) handleAdminBulkTeamMembers(w http.ResponseWriter, r *http.Request) {
	teamID := strings.TrimSpace(chi.URLParam(r, "teamID"))
	team, op, ok := s.resolveAuthorizedMembershipTeam(w, r, teamID, true)
	if !ok {
		return
	}
	var req controlplane.BulkTeamMembersInput
	if err := decodeAdminJSON(w, r, &req); err != nil {
		httpx.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Message: err.Error()})
		return
	}
	if !verifyExplicitOrgMatch(w, r, team.OrgID, req.OrgID) {
		return
	}
	results, removed, err := s.projectService().BulkSyncTeamMembers(r.Context(), op, team, req)
	if err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{listFieldData: results, "upserted": len(results), "removed": removed})
}
