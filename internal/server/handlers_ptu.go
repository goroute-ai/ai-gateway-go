package server

import (
	"errors"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/goroute-ai/ai-gateway-go/internal/controlplane"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/httpx"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

func (s *GatewayServer) resolveAuthorizedPTUDeployment(w http.ResponseWriter, r *http.Request, depID string, write bool) (*domain.Deployment, string, bool) {
	dep, targetOrgID, err := s.ptuService().ResolveDeploymentAndOrg(r.Context(), depID)
	if err != nil || dep == nil {
		if _, ok := s.authorizeAdmin(w, r, resolveScopedOrgID(r, r.URL.Query().Get("org_id")), write); !ok {
			return nil, "", false
		}
		if err != nil && !errors.Is(err, storage.ErrNotFound) {
			httpx.WriteHTTPError(w, err)
			return nil, "", false
		}
		httpx.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusNotFound, Type: domain.ErrorTypeNotFound, Code: errCodeDeploymentNotFound, Message: errMsgDeploymentNotFound})
		return nil, "", false
	}
	if _, ok := s.authorizeAdmin(w, r, targetOrgID, write); !ok {
		return nil, "", false
	}
	return dep, targetOrgID, true
}

func (s *GatewayServer) handleAdminUpsertDeploymentPTUShare(w http.ResponseWriter, r *http.Request) {
	depID := strings.TrimSpace(chi.URLParam(r, "depID"))
	if depID == "" {
		httpx.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: "missing_deployment_id", Message: "depID is required"})
		return
	}
	dep, targetOrgID, ok := s.resolveAuthorizedPTUDeployment(w, r, depID, true)
	if !ok {
		return
	}
	if !s.ptuService().SupportsPTU() {
		httpx.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusNotImplemented, Type: domain.ErrorTypeServer, Code: "ptu_shares_unsupported", Message: "Configured storage repository does not support PTU shares"})
		return
	}
	var req struct {
		OrgID       *string `json:"org_id,omitempty"`
		TeamID      string  `json:"team_id"`
		ReservedRPM int     `json:"reserved_rpm"`
		ReservedTPM int     `json:"reserved_tpm"`
	}
	if err := decodeAdminJSON(w, r, &req); err != nil {
		httpx.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Message: err.Error()})
		return
	}
	if !verifyExplicitOrgMatch(w, r, targetOrgID, req.OrgID) {
		return
	}
	share, err := s.ptuService().UpsertPTUShare(r.Context(), dep, targetOrgID, controlplane.UpsertPTUShareInput{
		TeamID:      req.TeamID,
		ReservedRPM: req.ReservedRPM,
		ReservedTPM: req.ReservedTPM,
	})
	if err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, share)
}

func (s *GatewayServer) handleAdminListDeploymentPTUShares(w http.ResponseWriter, r *http.Request) {
	depID := strings.TrimSpace(chi.URLParam(r, "depID"))
	if depID == "" {
		httpx.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: "missing_deployment_id", Message: "depID is required"})
		return
	}
	_, targetOrgID, ok := s.resolveAuthorizedPTUDeployment(w, r, depID, false)
	if !ok {
		return
	}
	if !verifyExplicitOrgMatch(w, r, targetOrgID, nil) {
		return
	}
	shares, err := s.ptuService().ListPTUShares(r.Context(), depID)
	if err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	page, total, limit, offset, ok := applyListPagination(w, r, shares)
	if !ok {
		return
	}
	writePaginatedList(w, page, total, limit, offset)
}

func (s *GatewayServer) handleAdminDeleteDeploymentPTUShare(w http.ResponseWriter, r *http.Request) {
	depID := strings.TrimSpace(chi.URLParam(r, "depID"))
	teamID := strings.TrimSpace(chi.URLParam(r, "teamID"))
	if depID == "" || teamID == "" {
		httpx.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: "missing_ptu_share_params", Message: "depID and teamID are required"})
		return
	}
	_, targetOrgID, ok := s.resolveAuthorizedPTUDeployment(w, r, depID, true)
	if !ok {
		return
	}
	if !verifyExplicitOrgMatch(w, r, targetOrgID, nil) {
		return
	}
	if err := s.ptuService().DeletePTUShare(r.Context(), depID, teamID, targetOrgID); err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		adminFieldStatus: adminStatusDeleted,
		"deployment_id":  depID,
		adminFieldTeamID: teamID,
	})
}

func (s *GatewayServer) handleAdminUpsertPriorityClass(w http.ResponseWriter, r *http.Request) {
	var req controlplane.UpsertPriorityClassInput
	if err := decodeAdminJSON(w, r, &req); err != nil {
		httpx.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Message: err.Error()})
		return
	}
	orgID := resolveScopedOrgID(r, strings.TrimSpace(req.OrgID))
	if _, ok := s.authorizeAdmin(w, r, orgID, true); !ok {
		return
	}
	pc, err := s.ptuService().UpsertPriorityClass(r.Context(), orgID, req)
	if err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, pc)
}

func (s *GatewayServer) handleAdminListPriorityClasses(w http.ResponseWriter, r *http.Request) {
	orgID := resolveScopedOrgID(r, strings.TrimSpace(r.URL.Query().Get("org_id")))
	if _, ok := s.authorizeAdmin(w, r, orgID, false); !ok {
		return
	}
	classes, err := s.ptuService().ListPriorityClasses(r.Context(), orgID)
	if err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	page, total, limit, offset, ok := applyListPagination(w, r, classes)
	if !ok {
		return
	}
	writePaginatedList(w, page, total, limit, offset)
}
