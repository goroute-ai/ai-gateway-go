package server

import (
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/goroute-ai/ai-gateway-go/internal/controlplane"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/httpx"
)

func (s *GatewayServer) handleAdminCreateModelGroup(w http.ResponseWriter, r *http.Request) {
	var req struct {
		domain.ModelGroup
		LegacyFallbackGroups []string `json:"fallback_groups,omitempty"`
	}
	if err := decodeAdminJSON(w, r, &req); err != nil {
		httpx.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Message: err.Error()})
		return
	}
	mg := req.ModelGroup
	if len(mg.FallbackGroupIDs) == 0 && len(req.LegacyFallbackGroups) > 0 {
		mg.FallbackGroupIDs = req.LegacyFallbackGroups
	}
	if err := controlplane.ValidateModelGroupFields(&mg); err != nil {
		httpx.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Message: err.Error()})
		return
	}
	mg.OrgID = resolveScopedOrgID(r, mg.OrgID)
	if _, ok := s.authorizeAdmin(w, r, mg.OrgID, true); !ok {
		return
	}
	created, err := s.routingAdminService().CreateModelGroup(r.Context(), &mg)
	if err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, created)
}

func (s *GatewayServer) handleAdminListModelGroups(w http.ResponseWriter, r *http.Request) {
	orgID := resolveScopedOrgID(r, r.URL.Query().Get("org_id"))
	if _, ok := s.authorizeAdmin(w, r, orgID, false); !ok {
		return
	}
	groups, err := s.routingAdminService().ListModelGroups(r.Context(), orgID)
	if err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	page, total, limit, offset, ok := applyListPagination(w, r, groups)
	if !ok {
		return
	}
	writePaginatedList(w, page, total, limit, offset)
}

func (s *GatewayServer) handleAdminGetModelGroup(w http.ResponseWriter, r *http.Request) {
	groupID := strings.TrimSpace(chi.URLParam(r, "groupID"))
	mg, err := s.routingAdminService().GetModelGroup(r.Context(), groupID)
	if err != nil || mg == nil {
		if _, ok := s.authorizeAdmin(w, r, resolveScopedOrgID(r, r.URL.Query().Get("org_id")), false); !ok {
			return
		}
		httpx.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusNotFound, Type: domain.ErrorTypeNotFound, Code: "model_group_not_found", Message: "Model group not found"})
		return
	}
	if _, ok := s.authorizeAdmin(w, r, mg.OrgID, false); !ok {
		return
	}
	writeJSON(w, http.StatusOK, mg)
}

func (s *GatewayServer) handleAdminUpdateModelGroup(w http.ResponseWriter, r *http.Request) {
	groupID := strings.TrimSpace(chi.URLParam(r, "groupID"))
	existing, err := s.routingAdminService().GetModelGroup(r.Context(), groupID)
	if err != nil || existing == nil {
		if _, ok := s.authorizeAdmin(w, r, resolveScopedOrgID(r, r.URL.Query().Get("org_id")), true); !ok {
			return
		}
		httpx.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusNotFound, Type: domain.ErrorTypeNotFound, Code: "model_group_not_found", Message: "Model group not found"})
		return
	}
	if _, ok := s.authorizeAdmin(w, r, existing.OrgID, true); !ok {
		return
	}
	var req controlplane.ModelGroupPatch
	if err := decodeAdminJSON(w, r, &req); err != nil {
		httpx.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Message: err.Error()})
		return
	}
	updated, err := s.routingAdminService().UpdateModelGroup(r.Context(), existing, &req)
	if err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

func (s *GatewayServer) handleAdminDeleteModelGroup(w http.ResponseWriter, r *http.Request) {
	groupID := strings.TrimSpace(chi.URLParam(r, "groupID"))
	existing, err := s.routingAdminService().GetModelGroup(r.Context(), groupID)
	if err != nil || existing == nil {
		if _, ok := s.authorizeAdmin(w, r, resolveScopedOrgID(r, r.URL.Query().Get("org_id")), true); !ok {
			return
		}
		httpx.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusNotFound, Type: domain.ErrorTypeNotFound, Code: "model_group_not_found", Message: "Model group not found"})
		return
	}
	if _, ok := s.authorizeAdmin(w, r, existing.OrgID, true); !ok {
		return
	}
	if err := s.routingAdminService().DeleteModelGroup(r.Context(), existing); err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{adminFieldStatus: adminStatusDeleted, "id": groupID})
}

func (s *GatewayServer) handleAdminCreateDeployment(w http.ResponseWriter, r *http.Request) {
	var dep domain.Deployment
	if err := decodeAdminJSON(w, r, &dep); err != nil {
		httpx.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Message: err.Error()})
		return
	}
	created, err := s.routingAdminService().CreateDeployment(r.Context(), &dep, func(orgID string) error {
		_, err := s.checkAdminAuth(r, orgID, true)
		return err
	})
	if err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, created)
}

func (s *GatewayServer) handleAdminListDeployments(w http.ResponseWriter, r *http.Request) {
	groupID := r.URL.Query().Get("model_group_id")
	targetOrgID := s.routingAdminService().ResolveDeploymentOrgID(r.Context(), groupID)
	if _, ok := s.authorizeAdmin(w, r, targetOrgID, false); !ok {
		return
	}
	deps, err := s.routingAdminService().ListDeployments(r.Context(), groupID)
	if err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	page, total, limit, offset, ok := applyListPagination(w, r, deps)
	if !ok {
		return
	}
	writePaginatedList(w, page, total, limit, offset)
}

func (s *GatewayServer) handleAdminGetDeployment(w http.ResponseWriter, r *http.Request) {
	depID := strings.TrimSpace(chi.URLParam(r, "depID"))
	dep, err := s.routingAdminService().GetDeployment(r.Context(), depID)
	if err != nil || dep == nil {
		if _, ok := s.authorizeAdmin(w, r, "", false); !ok {
			return
		}
		httpx.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusNotFound, Type: domain.ErrorTypeNotFound, Code: errCodeDeploymentNotFound, Message: errMsgDeploymentNotFound})
		return
	}
	targetOrgID := s.routingAdminService().ResolveDeploymentOrgID(r.Context(), dep.ModelGroupID)
	if _, ok := s.authorizeAdmin(w, r, targetOrgID, false); !ok {
		return
	}
	writeJSON(w, http.StatusOK, dep)
}

func (s *GatewayServer) handleAdminPatchDeployment(w http.ResponseWriter, r *http.Request) {
	depID := strings.TrimSpace(chi.URLParam(r, "depID"))
	existing, err := s.routingAdminService().GetDeployment(r.Context(), depID)
	if err != nil || existing == nil {
		if _, ok := s.authorizeAdmin(w, r, "", true); !ok {
			return
		}
		httpx.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusNotFound, Type: domain.ErrorTypeNotFound, Code: errCodeDeploymentNotFound, Message: errMsgDeploymentNotFound})
		return
	}
	targetOrgID := s.routingAdminService().ResolveDeploymentOrgID(r.Context(), existing.ModelGroupID)
	if _, ok := s.authorizeAdmin(w, r, targetOrgID, true); !ok {
		return
	}
	var req controlplane.DeploymentPatch
	if err := decodeAdminJSON(w, r, &req); err != nil {
		httpx.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Message: err.Error()})
		return
	}
	updated, err := s.routingAdminService().PatchDeployment(r.Context(), existing, targetOrgID, &req)
	if err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

func (s *GatewayServer) handleAdminDeleteDeployment(w http.ResponseWriter, r *http.Request) {
	depID := strings.TrimSpace(chi.URLParam(r, "depID"))
	existing, err := s.routingAdminService().GetDeployment(r.Context(), depID)
	if err != nil || existing == nil {
		if _, ok := s.authorizeAdmin(w, r, "", true); !ok {
			return
		}
		httpx.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusNotFound, Type: domain.ErrorTypeNotFound, Code: errCodeDeploymentNotFound, Message: errMsgDeploymentNotFound})
		return
	}
	targetOrgID := s.routingAdminService().ResolveDeploymentOrgID(r.Context(), existing.ModelGroupID)
	if _, ok := s.authorizeAdmin(w, r, targetOrgID, true); !ok {
		return
	}
	if err := s.routingAdminService().DeleteDeployment(r.Context(), existing, targetOrgID); err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{adminFieldStatus: adminStatusDeleted, "id": depID})
}
