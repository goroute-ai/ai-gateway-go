package server

import (
	"context"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/goroute-ai/ai-gateway-go/internal/controlplane"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/httpx"
)

func handleAdminUpdateLifecycle[E, Req any](
	w http.ResponseWriter,
	r *http.Request,
	resolve func() (*E, *domain.OperatorContext, bool),
	orgOf func(*E) string,
	reqOrgOf func(*Req) *string,
	update func(ctx context.Context, op *domain.OperatorContext, existing *E, req *Req) (*E, error),
) {
	existing, op, ok := resolve()
	if !ok {
		return
	}
	var req Req
	if err := decodeAdminJSON(w, r, &req); err != nil {
		httpx.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Message: err.Error()})
		return
	}
	if !verifyExplicitOrgMatch(w, r, orgOf(existing), reqOrgOf(&req)) {
		return
	}
	updated, err := update(r.Context(), op, existing, &req)
	if err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

func (s *GatewayServer) handleAdminUpdateTeam(w http.ResponseWriter, r *http.Request) {
	teamID := strings.TrimSpace(chi.URLParam(r, "teamID"))
	if teamID == "" {
		httpx.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: "missing_team_id", Message: "teamID is required"})
		return
	}
	existing, err := s.lifecycleService().GetTeam(r.Context(), teamID)
	if err != nil || existing == nil {
		if _, ok := s.authorizeTeamAdmin(w, r, resolveScopedOrgID(r, r.URL.Query().Get("org_id")), teamID, true); !ok {
			return
		}
		httpx.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusNotFound, Type: domain.ErrorTypeNotFound, Code: errCodeTeamNotFound, Message: errMsgTeamNotFound})
		return
	}
	op, ok := s.authorizeTeamAdmin(w, r, existing.OrgID, existing.ID, true)
	if !ok {
		return
	}
	var req controlplane.UpdateTeamInput
	if err := decodeAdminJSON(w, r, &req); err != nil {
		httpx.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Message: err.Error()})
		return
	}
	if !verifyExplicitOrgMatch(w, r, existing.OrgID, req.OrgID) {
		return
	}
	updated, err := s.lifecycleService().UpdateTeam(r.Context(), op, existing, &req)
	if err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

func (s *GatewayServer) handleAdminDeleteTeam(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxAdminRequestBodyBytes)
	teamID := strings.TrimSpace(chi.URLParam(r, "teamID"))
	if teamID == "" {
		httpx.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: "missing_team_id", Message: "teamID is required"})
		return
	}
	existing, err := s.lifecycleService().GetTeam(r.Context(), teamID)
	if err != nil || existing == nil {
		if _, ok := s.authorizeAdmin(w, r, resolveScopedOrgID(r, r.URL.Query().Get("org_id")), true); !ok {
			return
		}
		httpx.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusNotFound, Type: domain.ErrorTypeNotFound, Code: errCodeTeamNotFound, Message: errMsgTeamNotFound})
		return
	}
	if _, ok := s.authorizeAdmin(w, r, existing.OrgID, true); !ok {
		return
	}
	if !verifyExplicitOrgMatch(w, r, existing.OrgID, nil) {
		return
	}
	if err := s.lifecycleService().DeleteTeam(r.Context(), existing); err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{adminFieldStatus: adminStatusDeleted, "id": teamID})
}

func (s *GatewayServer) resolveAuthorizedUser(w http.ResponseWriter, r *http.Request, userID string) (*domain.User, *domain.OperatorContext, bool) {
	if userID == "" {
		httpx.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: "missing_user_id", Message: "userID is required"})
		return nil, nil, false
	}
	existing, err := s.lifecycleService().LookupUserByID(r.Context(), userID)
	if err != nil || existing == nil {
		if _, ok := s.authorizeAdmin(w, r, resolveScopedOrgID(r, r.URL.Query().Get("org_id")), true); !ok {
			return nil, nil, false
		}
		httpx.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusNotFound, Type: domain.ErrorTypeNotFound, Code: "user_not_found", Message: "User not found"})
		return nil, nil, false
	}
	op, ok := s.authorizeAdmin(w, r, existing.OrgID, true)
	if !ok {
		return nil, nil, false
	}
	if !ensureOperatorCanMutateTargetRole(w, op, existing.Role, "user") {
		return nil, nil, false
	}
	return existing, op, true
}

func (s *GatewayServer) handleAdminUpdateUser(w http.ResponseWriter, r *http.Request) {
	handleAdminUpdateLifecycle(
		w, r,
		func() (*domain.User, *domain.OperatorContext, bool) {
			return s.resolveAuthorizedUser(w, r, strings.TrimSpace(chi.URLParam(r, "userID")))
		},
		func(u *domain.User) string { return u.OrgID },
		func(req *controlplane.UpdateUserInput) *string { return req.OrgID },
		s.lifecycleService().UpdateUser,
	)
}

func (s *GatewayServer) handleAdminDeleteUser(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxAdminRequestBodyBytes)
	userID := strings.TrimSpace(chi.URLParam(r, "userID"))
	existing, op, ok := s.resolveAuthorizedUser(w, r, userID)
	if !ok || !verifyExplicitOrgMatch(w, r, existing.OrgID, nil) {
		return
	}
	if err := s.lifecycleService().DeleteUser(r.Context(), op, existing); err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{adminFieldStatus: adminStatusDeleted, "id": userID})
}

func (s *GatewayServer) resolveAuthorizedKey(w http.ResponseWriter, r *http.Request, keyID string) (*domain.VirtualKey, *domain.OperatorContext, bool) {
	if keyID == "" {
		httpx.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: "missing_key_id", Message: "keyID is required"})
		return nil, nil, false
	}
	existing, err := s.lifecycleService().GetVirtualKeyByID(r.Context(), keyID)
	if err != nil || existing == nil {
		if _, ok := s.authorizeTeamAdmin(w, r, resolveScopedOrgID(r, r.URL.Query().Get("org_id")), resolveScopedTeamID(r, r.URL.Query().Get("team_id")), true); !ok {
			return nil, nil, false
		}
		httpx.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusNotFound, Type: domain.ErrorTypeNotFound, Code: "virtual_key_not_found", Message: "Virtual key not found"})
		return nil, nil, false
	}
	op, ok := s.authorizeTeamAdmin(w, r, existing.OrgID, existing.TeamID, true)
	if !ok {
		return nil, nil, false
	}
	if !ensureOperatorCanMutateTargetRole(w, op, existing.Role, "virtual key") {
		return nil, nil, false
	}
	return existing, op, true
}

func (s *GatewayServer) handleAdminUpdateKey(w http.ResponseWriter, r *http.Request) {
	handleAdminUpdateLifecycle(
		w, r,
		func() (*domain.VirtualKey, *domain.OperatorContext, bool) {
			return s.resolveAuthorizedKey(w, r, strings.TrimSpace(chi.URLParam(r, "keyID")))
		},
		func(k *domain.VirtualKey) string { return k.OrgID },
		func(req *controlplane.UpdateKeyInput) *string { return req.OrgID },
		s.lifecycleService().UpdateKey,
	)
}

func (s *GatewayServer) handleAdminRotateKey(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxAdminRequestBodyBytes)
	existing, op, ok := s.resolveAuthorizedKey(w, r, strings.TrimSpace(chi.URLParam(r, "keyID")))
	if !ok {
		return
	}
	var req struct {
		OrgID              *string `json:"org_id,omitempty"`
		GracePeriodSeconds *int64  `json:"grace_period_seconds,omitempty"`
	}
	if gwErr := decodeAdminJSONStrictOptional(w, r, &req); gwErr != nil {
		httpx.WriteHTTPError(w, gwErr)
		return
	}
	if !verifyExplicitOrgMatch(w, r, existing.OrgID, req.OrgID) {
		return
	}
	rotated, err := s.lifecycleService().RotateKey(r.Context(), op, existing, req.GracePeriodSeconds)
	if err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, rotated)
}
