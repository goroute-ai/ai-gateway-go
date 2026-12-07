package server

import (
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/goroute-ai/ai-gateway-go/internal/controlplane"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/httpx"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

// handleAdminUpsertQuotaPolicy handles `PUT /admin/v1/quotas`.
func (s *GatewayServer) handleAdminUpsertQuotaPolicy(w http.ResponseWriter, r *http.Request) {
	var req controlplane.UpsertQuotaPolicyInput
	if gwErr := decodeAdminJSONStrict(w, r, &req); gwErr != nil {
		httpx.WriteHTTPError(w, gwErr)
		return
	}
	req.OrgID = resolveScopedOrgID(r, req.OrgID)
	if _, ok := s.authorizeAdmin(w, r, req.OrgID, true); !ok {
		return
	}
	policy, err := s.quotaAdminService().UpsertQuotaPolicy(r.Context(), req)
	if err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, policy)
}

// handleAdminListQuotaPolicies handles `GET /admin/v1/quotas`.
func (s *GatewayServer) handleAdminListQuotaPolicies(w http.ResponseWriter, r *http.Request) {
	orgID := resolveScopedOrgID(r, r.URL.Query().Get("org_id"))
	if _, ok := s.authorizeAdmin(w, r, orgID, false); !ok {
		return
	}
	var scopeType domain.QuotaScopeType
	if rawScope := strings.TrimSpace(r.URL.Query().Get("scope_type")); rawScope != "" {
		scopeType = controlplane.NormalizeQuotaScopeType(domain.QuotaScopeType(rawScope))
		if !scopeType.IsValid() {
			httpx.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: "invalid_scope_type", Message: "Unsupported quota scope_type"})
			return
		}
	}
	activeOnly := false
	if rawActive := strings.TrimSpace(r.URL.Query().Get("active_only")); rawActive != "" {
		parsed, err := strconv.ParseBool(rawActive)
		if err != nil {
			httpx.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: "invalid_active_only", Message: "active_only must be a boolean"})
			return
		}
		activeOnly = parsed
	}
	list, err := s.quotaAdminService().ListQuotaPolicies(r.Context(), storage.QuotaPolicyFilter{
		OrgID:        orgID,
		ScopeType:    scopeType,
		ScopeID:      strings.TrimSpace(r.URL.Query().Get("scope_id")),
		ModelPattern: strings.TrimSpace(r.URL.Query().Get("model_pattern")),
		ActiveOnly:   activeOnly,
	})
	if err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	page, total, limit, offset, ok := applyListPagination(w, r, list)
	if !ok {
		return
	}
	writePaginatedList(w, page, total, limit, offset)
}

// handleAdminDeleteQuotaPolicy handles `DELETE /admin/v1/quotas/{policyID}`.
func (s *GatewayServer) handleAdminDeleteQuotaPolicy(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxAdminRequestBodyBytes)
	policyID := strings.TrimSpace(chi.URLParam(r, "policyID"))
	if policyID == "" {
		httpx.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: "missing_policy_id", Message: "policyID is required"})
		return
	}
	existing, err := s.quotaAdminService().GetQuotaPolicy(r.Context(), policyID)
	if err != nil || existing == nil {
		if gwErr, ok := errors.AsType[*domain.GatewayError](err); ok && gwErr.StatusCode == http.StatusNotImplemented {
			httpx.WriteHTTPError(w, gwErr)
			return
		}
		if _, authOK := s.authorizeAdmin(w, r, resolveScopedOrgID(r, r.URL.Query().Get("org_id")), true); !authOK {
			return
		}
		httpx.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusNotFound, Type: domain.ErrorTypeNotFound, Code: "quota_policy_not_found", Message: "Quota policy not found"})
		return
	}
	if _, authOK := s.authorizeAdmin(w, r, existing.OrgID, true); !authOK {
		return
	}
	if !verifyExplicitOrgMatch(w, r, existing.OrgID, nil) {
		return
	}
	if err := s.quotaAdminService().DeleteQuotaPolicy(r.Context(), existing); err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{adminFieldStatus: adminStatusDeleted, "id": policyID})
}

// handleAdminUpsertBudgetWindow handles `PUT /admin/v1/budget-windows`.
func (s *GatewayServer) handleAdminUpsertBudgetWindow(w http.ResponseWriter, r *http.Request) {
	var req controlplane.UpsertBudgetWindowInput
	if gwErr := decodeAdminJSONStrict(w, r, &req); gwErr != nil {
		httpx.WriteHTTPError(w, gwErr)
		return
	}
	req.OrgID = resolveScopedOrgID(r, req.OrgID)
	if _, ok := s.authorizeAdmin(w, r, req.OrgID, true); !ok {
		return
	}
	limit, err := s.quotaAdminService().UpsertBudgetWindow(r.Context(), req)
	if err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, limit)
}

// handleAdminListBudgetWindows handles `GET /admin/v1/budget-windows`.
func (s *GatewayServer) handleAdminListBudgetWindows(w http.ResponseWriter, r *http.Request) {
	orgID := resolveScopedOrgID(r, r.URL.Query().Get("org_id"))
	if _, ok := s.authorizeAdmin(w, r, orgID, false); !ok {
		return
	}
	var scopeType domain.QuotaScopeType
	if rawScope := strings.TrimSpace(r.URL.Query().Get("scope_type")); rawScope != "" {
		scopeType = controlplane.NormalizeQuotaScopeType(domain.QuotaScopeType(rawScope))
		if !scopeType.IsValid() {
			httpx.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: "invalid_scope_type", Message: "Unsupported budget window scope_type"})
			return
		}
	}
	var windowType domain.BudgetWindowType
	if rawWindow := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("window_type"))); rawWindow != "" {
		windowType = domain.BudgetWindowType(rawWindow)
		if !windowType.IsValid() {
			httpx.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: "invalid_window_type", Message: "window_type must be daily, weekly, monthly, or rolling_24h"})
			return
		}
	}
	list, err := s.quotaAdminService().ListBudgetWindows(r.Context(), storage.BudgetWindowFilter{
		OrgID:      orgID,
		ScopeType:  scopeType,
		ScopeID:    strings.TrimSpace(r.URL.Query().Get("scope_id")),
		WindowType: windowType,
	})
	if err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	page, total, limit, offset, ok := applyListPagination(w, r, list)
	if !ok {
		return
	}
	writePaginatedList(w, page, total, limit, offset)
}

// handleAdminSetKeyTempBudget handles `POST /admin/v1/keys/{keyID}/temp-budget`.
func (s *GatewayServer) handleAdminSetKeyTempBudget(w http.ResponseWriter, r *http.Request) {
	keyID := strings.TrimSpace(chi.URLParam(r, "keyID"))
	if keyID == "" {
		httpx.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: "missing_key_id", Message: "keyID is required"})
		return
	}
	existing, err := s.quotaAdminService().GetVirtualKeyByID(r.Context(), keyID)
	if err != nil || existing == nil {
		if _, ok := s.authorizeAdmin(w, r, resolveScopedOrgID(r, r.URL.Query().Get("org_id")), true); !ok {
			return
		}
		httpx.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusNotFound, Type: domain.ErrorTypeNotFound, Code: "virtual_key_not_found", Message: "Virtual key not found"})
		return
	}
	op, ok := s.authorizeAdmin(w, r, existing.OrgID, true)
	if !ok {
		return
	}
	if !ensureOperatorCanMutateTargetRole(w, op, existing.Role, "virtual key") {
		return
	}
	var req controlplane.TempBudgetInput
	if gwErr := decodeAdminJSONStrict(w, r, &req); gwErr != nil {
		httpx.WriteHTTPError(w, gwErr)
		return
	}
	if !verifyExplicitOrgMatch(w, r, existing.OrgID, req.OrgID) {
		return
	}
	saved, err := s.quotaAdminService().SetKeyTempBudget(r.Context(), op, existing, req)
	if err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, saved)
}
