package server

import (
	"context"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/goroute-ai/ai-gateway-go/internal/auth"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/httpx"
)

func (s *GatewayServer) handleAdminCreateOrg(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.authorizeAdmin(w, r, "", true); !ok {
		return
	}
	var org domain.Organization
	if err := decodeAdminJSON(w, r, &org); err != nil {
		httpx.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Message: err.Error()})
		return
	}
	created, err := s.orgService().CreateOrg(r.Context(), &org)
	if err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, created)
}

func (s *GatewayServer) handleAdminListOrgs(w http.ResponseWriter, r *http.Request) {
	limit, offset, pagErr := parseListPagination(r)
	if pagErr != nil {
		writePaginationError(w, pagErr)
		return
	}
	op := auth.OperatorFromContext(r.Context())
	if op != nil && op.Role != domain.OperatorRolePlatformAdmin {
		if _, ok := s.authorizeAdmin(w, r, op.OrgID, false); !ok {
			return
		}
		org, err := s.orgService().GetOrg(r.Context(), op.OrgID)
		if err != nil {
			httpx.WriteHTTPError(w, err)
			return
		}
		page, total := paginateSlice([]*domain.Organization{org}, limit, offset)
		writePaginatedList(w, page, total, limit, offset)
		return
	}
	if _, ok := s.authorizeAdmin(w, r, "", false); !ok {
		return
	}
	orgs, err := s.orgService().ListOrgs(r.Context())
	if err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	page, total := paginateSlice(orgs, limit, offset)
	writePaginatedList(w, page, total, limit, offset)
}

func handleAdminSetOrgResource[T any](
	s *GatewayServer,
	w http.ResponseWriter,
	r *http.Request,
	save func(ctx context.Context, orgID string, item *T) (*T, error),
) {
	orgID := chi.URLParam(r, "orgID")
	if _, ok := s.authorizeAdmin(w, r, orgID, true); !ok {
		return
	}
	var item T
	if err := decodeAdminJSON(w, r, &item); err != nil {
		httpx.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Message: err.Error()})
		return
	}
	saved, err := save(r.Context(), orgID, &item)
	if err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, saved)
}

func (s *GatewayServer) handleAdminSetOrgSubscription(w http.ResponseWriter, r *http.Request) {
	handleAdminSetOrgResource(s, w, r, s.orgService().SetOrgSubscription)
}

func (s *GatewayServer) handleAdminGetOrgSubscriptions(w http.ResponseWriter, r *http.Request) {
	orgID := chi.URLParam(r, "orgID")
	if _, ok := s.authorizeAdmin(w, r, orgID, false); !ok {
		return
	}
	subs, err := s.orgService().GetOrgSubscriptions(r.Context(), orgID)
	if err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{listFieldData: subs})
}

func (s *GatewayServer) handleAdminSetOrgModelPolicy(w http.ResponseWriter, r *http.Request) {
	handleAdminSetOrgResource(s, w, r, s.orgService().SetOrgModelPolicy)
}

func (s *GatewayServer) handleAdminGetOrgModelPolicies(w http.ResponseWriter, r *http.Request) {
	orgID := chi.URLParam(r, "orgID")
	if _, ok := s.authorizeAdmin(w, r, orgID, false); !ok {
		return
	}
	pols, err := s.orgService().GetOrgModelPolicies(r.Context(), orgID)
	if err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{listFieldData: pols})
}

func (s *GatewayServer) handleAdminSetGuardrailPolicy(w http.ResponseWriter, r *http.Request) {
	orgID := chi.URLParam(r, "orgID")
	if _, ok := s.authorizeAdmin(w, r, orgID, true); !ok {
		return
	}
	pol := domain.GuardrailPolicy{
		Mode:         domain.GuardrailModeEnforce,
		ScanAllRoles: true,
	}
	if err := decodeAdminJSON(w, r, &pol); err != nil {
		httpx.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Message: err.Error()})
		return
	}
	saved, err := s.orgService().SetGuardrailPolicy(r.Context(), orgID, &pol)
	if err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, saved)
}

func (s *GatewayServer) handleAdminGetGuardrailPolicy(w http.ResponseWriter, r *http.Request) {
	orgID := chi.URLParam(r, "orgID")
	if _, ok := s.authorizeAdmin(w, r, orgID, false); !ok {
		return
	}
	pol, err := s.orgService().GetGuardrailPolicy(r.Context(), orgID)
	if err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, pol)
}

func (s *GatewayServer) handleAdminCreateTeam(w http.ResponseWriter, r *http.Request) {
	var team domain.Team
	if err := decodeAdminJSON(w, r, &team); err != nil {
		httpx.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Message: err.Error()})
		return
	}
	team.OrgID = resolveScopedOrgID(r, team.OrgID)
	if _, ok := s.authorizeAdmin(w, r, team.OrgID, true); !ok {
		return
	}
	created, err := s.teamService().CreateTeam(r.Context(), &team)
	if err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, created)
}

func (s *GatewayServer) handleAdminListTeams(w http.ResponseWriter, r *http.Request) {
	limit, offset, pagErr := parseListPagination(r)
	if pagErr != nil {
		writePaginationError(w, pagErr)
		return
	}
	orgID := resolveScopedOrgID(r, r.URL.Query().Get("org_id"))
	teamID := resolveScopedTeamID(r, r.URL.Query().Get("team_id"))
	op, ok := s.authorizeTeamAdmin(w, r, orgID, teamID, false)
	if !ok {
		return
	}
	teams, err := s.teamService().ListTeams(r.Context(), op, orgID, teamID)
	if err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	page, total := paginateSlice(teams, limit, offset)
	writePaginatedList(w, page, total, limit, offset)
}

func (s *GatewayServer) handleAdminCreateUser(w http.ResponseWriter, r *http.Request) {
	var user domain.User
	if err := decodeAdminJSON(w, r, &user); err != nil {
		httpx.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Message: err.Error()})
		return
	}
	user.OrgID = resolveScopedOrgID(r, user.OrgID)
	op, ok := s.authorizeAdmin(w, r, user.OrgID, true)
	if !ok {
		return
	}
	created, err := s.teamService().CreateUser(r.Context(), op, &user)
	if err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, created)
}

func (s *GatewayServer) handleAdminListUsers(w http.ResponseWriter, r *http.Request) {
	orgID := resolveScopedOrgID(r, r.URL.Query().Get("org_id"))
	teamID := resolveScopedTeamID(r, r.URL.Query().Get("team_id"))
	if _, ok := s.authorizeTeamAdmin(w, r, orgID, teamID, false); !ok {
		return
	}
	users, err := s.teamService().ListUsers(r.Context(), orgID, teamID)
	if err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	page, total, limit, offset, ok := applyListPagination(w, r, users)
	if !ok {
		return
	}
	writePaginatedList(w, page, total, limit, offset)
}
