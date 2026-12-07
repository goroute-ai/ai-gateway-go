package server

import (
	"errors"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/goroute-ai/ai-gateway-go/internal/controlplane"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/httpx"
)

func (s *GatewayServer) handleAdminCreateAccessGroupRule(w http.ResponseWriter, r *http.Request) {
	var req controlplane.CreateAccessRuleInput
	if err := decodeAdminJSON(w, r, &req); err != nil {
		httpx.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Message: err.Error()})
		return
	}
	orgID := resolveScopedOrgID(r, strings.TrimSpace(req.OrgID))
	if _, ok := s.authorizeAdmin(w, r, orgID, true); !ok {
		return
	}
	rule, err := s.accessRuleService().CreateRule(r.Context(), orgID, req)
	if err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, rule)
}

func (s *GatewayServer) handleAdminListAccessGroupRules(w http.ResponseWriter, r *http.Request) {
	orgID := resolveScopedOrgID(r, strings.TrimSpace(r.URL.Query().Get("org_id")))
	if _, ok := s.authorizeAdmin(w, r, orgID, false); !ok {
		return
	}
	activeOnly := strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("active_only")), "true")
	rules, err := s.accessRuleService().ListRules(r.Context(), orgID, activeOnly)
	if err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	page, total, limit, offset, ok := applyListPagination(w, r, rules)
	if !ok {
		return
	}
	writePaginatedList(w, page, total, limit, offset)
}

func (s *GatewayServer) handleAdminDeleteAccessGroupRule(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxAdminRequestBodyBytes)
	id := strings.TrimSpace(chi.URLParam(r, "id"))
	if id == "" {
		httpx.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: "missing_rule_id", Message: "id is required"})
		return
	}
	existing, err := s.accessRuleService().GetRule(r.Context(), id)
	if err != nil || existing == nil {
		if gwErr, ok := errors.AsType[*domain.GatewayError](err); ok && gwErr.StatusCode == http.StatusNotImplemented {
			httpx.WriteHTTPError(w, gwErr)
			return
		}
		if _, ok := s.authorizeAdmin(w, r, resolveScopedOrgID(r, r.URL.Query().Get("org_id")), true); !ok {
			return
		}
		httpx.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusNotFound, Type: domain.ErrorTypeNotFound, Code: "access_group_rule_not_found", Message: "Access group rule not found"})
		return
	}
	if _, ok := s.authorizeAdmin(w, r, existing.OrgID, true); !ok {
		return
	}
	if !verifyExplicitOrgMatch(w, r, existing.OrgID, nil) {
		return
	}
	if err := s.accessRuleService().DeleteRule(r.Context(), existing); err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{adminFieldStatus: adminStatusDeleted, "id": id})
}
