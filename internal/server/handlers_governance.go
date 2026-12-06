package server

import (
	"errors"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/goroute-ai/ai-gateway-go/internal/auth"
	"github.com/goroute-ai/ai-gateway-go/internal/controlplane"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/httpx"
)

func (s *GatewayServer) handleKeySelfInfo(w http.ResponseWriter, r *http.Request) {
	idCtx := auth.IdentityFromContext(r.Context())
	if idCtx == nil || idCtx.VirtualKeyID == "" {
		httpx.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusUnauthorized, Type: domain.ErrorTypeAuthentication, Code: "missing_identity", Message: "Valid virtual key is required"})
		return
	}
	safeCopy, err := s.governanceService().GetKeySelfInfo(r.Context(), idCtx.VirtualKeyID)
	if err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, safeCopy)
}

func (s *GatewayServer) handleAdminUpdateOrg(w http.ResponseWriter, r *http.Request) {
	orgID := strings.TrimSpace(chi.URLParam(r, "orgID"))
	if orgID == "" {
		httpx.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: "missing_org_id", Message: "orgID is required"})
		return
	}
	if _, ok := s.authorizeAdmin(w, r, orgID, true); !ok {
		return
	}
	var req controlplane.UpdateOrgInput
	if err := decodeAdminJSON(w, r, &req); err != nil {
		httpx.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Message: err.Error()})
		return
	}
	saved, err := s.governanceService().UpdateOrganization(r.Context(), orgID, &req)
	if err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, saved)
}

func (s *GatewayServer) handleAdminGetKey(w http.ResponseWriter, r *http.Request) {
	keyID := strings.TrimSpace(chi.URLParam(r, "keyID"))
	vk, err := s.governanceService().GetVirtualKeyByID(r.Context(), keyID)
	if err != nil || vk == nil {
		if _, ok := s.authorizeTeamAdmin(w, r, resolveScopedOrgID(r, r.URL.Query().Get("org_id")), resolveScopedTeamID(r, r.URL.Query().Get("team_id")), false); !ok {
			return
		}
		httpx.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusNotFound, Type: domain.ErrorTypeNotFound, Code: "virtual_key_not_found", Message: "Virtual key not found"})
		return
	}
	if _, ok := s.authorizeTeamAdmin(w, r, vk.OrgID, vk.TeamID, false); !ok {
		return
	}
	if !verifyExplicitOrgMatch(w, r, vk.OrgID, nil) {
		return
	}
	safeCopy := *vk
	safeCopy.RawKey = ""
	safeCopy.KeyHash = ""
	writeJSON(w, http.StatusOK, &safeCopy)
}

func (s *GatewayServer) handleAdminBlockKey(w http.ResponseWriter, r *http.Request) {
	keyID := strings.TrimSpace(chi.URLParam(r, "keyID"))
	vk, op, ok := s.resolveAuthorizedGovernanceKey(w, r, keyID, false)
	if !ok {
		return
	}
	var req struct {
		Reason string `json:"reason,omitempty"`
	}
	if gwErr := decodeAdminJSONStrictOptional(w, r, &req); gwErr != nil {
		httpx.WriteHTTPError(w, gwErr)
		return
	}
	actorID, err := s.governanceService().BlockKey(r.Context(), op, vk, req.Reason)
	if err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{adminFieldStatus: "blocked", "id": keyID, "revoked_by": actorID})
}

func (s *GatewayServer) handleAdminUnblockKey(w http.ResponseWriter, r *http.Request) {
	keyID := strings.TrimSpace(chi.URLParam(r, "keyID"))
	vk, op, ok := s.resolveAuthorizedGovernanceKey(w, r, keyID, true)
	if !ok {
		return
	}
	after, err := s.governanceService().UnblockKey(r.Context(), op, vk)
	if err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	if after != nil {
		writeJSON(w, http.StatusOK, after)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{adminFieldStatus: "active", "id": keyID})
}

func (s *GatewayServer) handleAdminResetKeySpend(w http.ResponseWriter, r *http.Request) {
	keyID := strings.TrimSpace(chi.URLParam(r, "keyID"))
	vk, op, ok := s.resolveAuthorizedGovernanceKey(w, r, keyID, false)
	if !ok {
		return
	}
	if err := s.governanceService().ResetKeySpend(r.Context(), op, vk); err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{adminFieldStatus: "reset", "id": keyID, "spent_micros": 0})
}

func (s *GatewayServer) authorizeGovernanceScope(w http.ResponseWriter, r *http.Request, orgID, teamID string, orgAdminOnly bool) (*domain.OperatorContext, bool) {
	if orgAdminOnly {
		return s.authorizeAdmin(w, r, orgID, true)
	}
	return s.authorizeTeamAdmin(w, r, orgID, teamID, true)
}

func (s *GatewayServer) resolveAuthorizedGovernanceKey(w http.ResponseWriter, r *http.Request, keyID string, orgAdminOnly bool) (*domain.VirtualKey, *domain.OperatorContext, bool) {
	vk, err := s.governanceService().GetVirtualKeyByID(r.Context(), keyID)
	if err != nil || vk == nil {
		scopedOrg := resolveScopedOrgID(r, r.URL.Query().Get("org_id"))
		scopedTeam := resolveScopedTeamID(r, r.URL.Query().Get(adminFieldTeamID))
		if _, ok := s.authorizeGovernanceScope(w, r, scopedOrg, scopedTeam, orgAdminOnly); !ok {
			return nil, nil, false
		}
		httpx.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusNotFound, Type: domain.ErrorTypeNotFound, Code: "virtual_key_not_found", Message: "Virtual key not found"})
		return nil, nil, false
	}
	op, ok := s.authorizeGovernanceScope(w, r, vk.OrgID, vk.TeamID, orgAdminOnly)
	if !ok || !ensureOperatorCanMutateTargetRole(w, op, vk.Role, "virtual key") || !verifyExplicitOrgMatch(w, r, vk.OrgID, nil) {
		return nil, nil, false
	}
	return vk, op, true
}

func (s *GatewayServer) handleAdminBulkUpdateKeys(w http.ResponseWriter, r *http.Request) {
	var req controlplane.BulkUpdateKeysInput
	if err := decodeAdminJSON(w, r, &req); err != nil {
		httpx.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Message: err.Error()})
		return
	}
	orgID := resolveScopedOrgID(r, req.OrgID)
	updatedKeys, err := s.governanceService().BulkUpdateKeys(r.Context(), orgID, req, func(vk *domain.VirtualKey, reactivating bool) (*domain.OperatorContext, error) {
		if reactivating {
			return s.checkAdminAuth(r, vk.OrgID, true)
		}
		return s.checkTeamAdminAuth(r, vk.OrgID, vk.TeamID, true)
	})
	if err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{listFieldData: updatedKeys, "updated": len(updatedKeys)})
}

func (s *GatewayServer) handleAdminResetTeamMemberSpend(w http.ResponseWriter, r *http.Request) {
	teamID := strings.TrimSpace(chi.URLParam(r, "teamID"))
	userID := strings.TrimSpace(chi.URLParam(r, "userID"))
	team, err := s.governanceService().GetTeam(r.Context(), teamID)
	if err != nil || team == nil {
		if _, ok := s.authorizeTeamAdmin(w, r, resolveScopedOrgID(r, r.URL.Query().Get("org_id")), teamID, true); !ok {
			return
		}
		httpx.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusNotFound, Type: domain.ErrorTypeNotFound, Code: errCodeTeamNotFound, Message: errMsgTeamNotFound})
		return
	}
	if _, ok := s.authorizeTeamAdmin(w, r, team.OrgID, team.ID, true); !ok {
		return
	}
	if err := s.governanceService().ResetTeamMemberSpend(r.Context(), team, userID); err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{adminFieldStatus: "reset", adminFieldTeamID: team.ID, adminFieldUserID: userID, "spent_micros": 0})
}

func (s *GatewayServer) handleAdminRotateKEK(w http.ResponseWriter, r *http.Request) {
	op, ok := s.authorizeAdmin(w, r, "", true)
	if !ok {
		return
	}
	var req controlplane.RotateKEKInput
	if gwErr := decodeAdminJSONStrict(w, r, &req); gwErr != nil {
		if gwErr.Code == "empty_request_body" {
			gwErr.Message = "new_master_key (>= 32 chars or 64-hex) is required"
		}
		httpx.WriteHTTPError(w, gwErr)
		return
	}
	rawDry := strings.TrimSpace(r.URL.Query().Get("dry_run"))
	req.DryRun = strings.EqualFold(rawDry, "true") || rawDry == "1"
	resp, err := s.governanceService().RotateKEK(r.Context(), op, req)
	if err != nil {
		if intErr, ok := errors.AsType[*controlplane.KEKRotationInternalError](err); ok {
			writeInternalServerError(w, r, intErr.Code, intErr.Message, intErr.Err)
			return
		}
		httpx.WriteHTTPError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

// --- Governed Developer Self-Service Key Endpoints (/v1/self/keys) ---

func (s *GatewayServer) handleSelfListKeys(w http.ResponseWriter, r *http.Request) {
	owned, err := s.governanceService().ListSelfKeys(r.Context(), auth.SelfServiceUserFromContext(r.Context()))
	if err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	page, total, limit, offset, ok := applyListPagination(w, r, owned)
	if !ok {
		return
	}
	writePaginatedList(w, page, total, limit, offset)
}

func (s *GatewayServer) handleSelfCreateKey(w http.ResponseWriter, r *http.Request) {
	user := auth.SelfServiceUserFromContext(r.Context())
	if _, err := s.governanceService().RequireSelfServiceOrg(r.Context(), user); err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	var req controlplane.SelfCreateKeyInput
	if err := decodeAdminJSON(w, r, &req); err != nil {
		httpx.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Message: err.Error()})
		return
	}
	vk, err := s.governanceService().CreateSelfKey(r.Context(), user, req)
	if err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, vk)
}

func (s *GatewayServer) handleSelfRevokeKey(w http.ResponseWriter, r *http.Request) {
	keyID := strings.TrimSpace(chi.URLParam(r, "keyID"))
	if err := s.governanceService().RevokeSelfKey(r.Context(), auth.SelfServiceUserFromContext(r.Context()), keyID); err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{adminFieldStatus: "revoked", "id": keyID})
}

func (s *GatewayServer) handleSelfRotateKey(w http.ResponseWriter, r *http.Request) {
	user := auth.SelfServiceUserFromContext(r.Context())
	if _, err := s.governanceService().RequireSelfServiceOrg(r.Context(), user); err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	var req struct {
		GracePeriodSec     int64  `json:"grace_period_sec,omitempty"`
		GracePeriodSeconds *int64 `json:"grace_period_seconds,omitempty"`
	}
	if gwErr := decodeAdminJSONStrictOptional(w, r, &req); gwErr != nil {
		httpx.WriteHTTPError(w, gwErr)
		return
	}
	graceSec := req.GracePeriodSec
	if req.GracePeriodSeconds != nil {
		graceSec = *req.GracePeriodSeconds
	}
	rotated, err := s.governanceService().RotateSelfKey(r.Context(), user, strings.TrimSpace(chi.URLParam(r, "keyID")), graceSec)
	if err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, rotated)
}
