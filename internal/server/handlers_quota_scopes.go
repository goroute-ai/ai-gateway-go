package server

import (
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/goroute-ai/ai-gateway-go/internal/controlplane"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/httpx"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

func parseActiveOnlyFlag(r *http.Request) bool {
	raw := strings.TrimSpace(r.URL.Query().Get("active_only"))
	return strings.EqualFold(raw, "true") || raw == "1"
}

func upsertResponseStatus(r *http.Request) int {
	if r.Method == http.MethodPost {
		return http.StatusCreated
	}
	return http.StatusOK
}

// resolveQuotaScopeResource resolves a named/ID resource after checking capability support and tenant auth.
func resolveQuotaScopeResource[T any](
	s *GatewayServer,
	w http.ResponseWriter,
	r *http.Request,
	id string,
	write bool,
	supported bool,
	missingCode, unsupportedCode, unsupportedMsg, notFoundCode, notFoundMsg string,
	lookup func(scopedOrg, id string) (*T, error),
	orgOf func(*T) string,
) (*T, bool) {
	if id == "" {
		httpx.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: missingCode, Message: "id is required"})
		return nil, false
	}
	scopedOrg := resolveScopedOrgID(r, r.URL.Query().Get("org_id"))
	if !supported {
		if _, authOK := s.authorizeAdmin(w, r, scopedOrg, write); !authOK {
			return nil, false
		}
		httpx.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusNotImplemented, Type: domain.ErrorTypeServer, Code: unsupportedCode, Message: unsupportedMsg})
		return nil, false
	}
	existing, err := lookup(scopedOrg, id)
	if err != nil || existing == nil {
		if _, authOK := s.authorizeAdmin(w, r, scopedOrg, write); !authOK {
			return nil, false
		}
		httpx.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusNotFound, Type: domain.ErrorTypeNotFound, Code: notFoundCode, Message: notFoundMsg})
		return nil, false
	}
	if _, authOK := s.authorizeAdmin(w, r, orgOf(existing), write); !authOK {
		return nil, false
	}
	return existing, true
}

// --- End Users (/admin/v1/end-users) ---

func (s *GatewayServer) handleAdminUpsertEndUser(w http.ResponseWriter, r *http.Request) {
	var req controlplane.UpsertEndUserInput
	if err := decodeAdminJSON(w, r, &req); err != nil {
		httpx.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: errCodeInvalidJSONBody, Message: err.Error()})
		return
	}
	req.OrgID = resolveScopedOrgID(r, req.OrgID)
	if _, ok := s.authorizeAdmin(w, r, req.OrgID, true); !ok {
		return
	}
	eu, err := s.quotaAdminService().UpsertEndUser(r.Context(), req)
	if err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	writeJSON(w, upsertResponseStatus(r), eu)
}

func (s *GatewayServer) handleAdminListEndUsers(w http.ResponseWriter, r *http.Request) {
	orgID := resolveScopedOrgID(r, r.URL.Query().Get("org_id"))
	if _, ok := s.authorizeAdmin(w, r, orgID, false); !ok {
		return
	}
	list, err := s.quotaAdminService().ListEndUsers(r.Context(), storage.EndUserFilter{
		OrgID:      orgID,
		EndUserID:  strings.TrimSpace(r.URL.Query().Get("end_user_id")),
		ActiveOnly: parseActiveOnlyFlag(r),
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

func (s *GatewayServer) handleAdminGetEndUser(w http.ResponseWriter, r *http.Request) {
	svc := s.quotaAdminService()
	existing, ok := resolveQuotaScopeResource(
		s, w, r, strings.TrimSpace(chi.URLParam(r, "id")), false, svc.SupportsEndUsers(),
		"missing_end_user_id", "end_users_unsupported", "Configured storage repository does not support end users",
		"end_user_not_found", "End user not found",
		func(scopedOrg, id string) (*domain.EndUser, error) {
			return svc.ResolveEndUser(r.Context(), scopedOrg, id)
		},
		func(e *domain.EndUser) string { return e.OrgID },
	)
	if !ok || !verifyExplicitOrgMatch(w, r, existing.OrgID, nil) {
		return
	}
	writeJSON(w, http.StatusOK, existing)
}

func (s *GatewayServer) handleAdminDeleteEndUser(w http.ResponseWriter, r *http.Request) {
	svc := s.quotaAdminService()
	existing, ok := resolveQuotaScopeResource(
		s, w, r, strings.TrimSpace(chi.URLParam(r, "id")), true, svc.SupportsEndUsers(),
		"missing_end_user_id", "end_users_unsupported", "Configured storage repository does not support end users",
		"end_user_not_found", "End user not found",
		func(scopedOrg, id string) (*domain.EndUser, error) {
			return svc.ResolveEndUser(r.Context(), scopedOrg, id)
		},
		func(e *domain.EndUser) string { return e.OrgID },
	)
	if !ok || !verifyExplicitOrgMatch(w, r, existing.OrgID, nil) {
		return
	}
	if err := svc.DeleteEndUser(r.Context(), existing); err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{adminStatusDeleted: true, "id": existing.ID})
}

// --- Tags (/admin/v1/tags) ---

func (s *GatewayServer) handleAdminUpsertTag(w http.ResponseWriter, r *http.Request) {
	var req controlplane.UpsertTagInput
	if err := decodeAdminJSON(w, r, &req); err != nil {
		httpx.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: errCodeInvalidJSONBody, Message: err.Error()})
		return
	}
	req.OrgID = resolveScopedOrgID(r, req.OrgID)
	if _, ok := s.authorizeAdmin(w, r, req.OrgID, true); !ok {
		return
	}
	t, err := s.quotaAdminService().UpsertTag(r.Context(), req)
	if err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	writeJSON(w, upsertResponseStatus(r), t)
}

func (s *GatewayServer) handleAdminListTags(w http.ResponseWriter, r *http.Request) {
	orgID := resolveScopedOrgID(r, r.URL.Query().Get("org_id"))
	if _, ok := s.authorizeAdmin(w, r, orgID, false); !ok {
		return
	}
	list, err := s.quotaAdminService().ListTags(r.Context(), storage.TagFilter{
		OrgID:      orgID,
		Tag:        strings.TrimSpace(r.URL.Query().Get("tag")),
		ActiveOnly: parseActiveOnlyFlag(r),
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

func (s *GatewayServer) handleAdminGetTag(w http.ResponseWriter, r *http.Request) {
	svc := s.quotaAdminService()
	existing, ok := resolveQuotaScopeResource(
		s, w, r, strings.TrimSpace(chi.URLParam(r, "id")), false, svc.SupportsTags(),
		"missing_tag_id", "tags_unsupported", "Configured storage repository does not support tags",
		"tag_not_found", "Tag not found",
		func(scopedOrg, id string) (*domain.Tag, error) { return svc.ResolveTag(r.Context(), scopedOrg, id) },
		func(t *domain.Tag) string { return t.OrgID },
	)
	if !ok || !verifyExplicitOrgMatch(w, r, existing.OrgID, nil) {
		return
	}
	writeJSON(w, http.StatusOK, existing)
}

func (s *GatewayServer) handleAdminDeleteTag(w http.ResponseWriter, r *http.Request) {
	svc := s.quotaAdminService()
	existing, ok := resolveQuotaScopeResource(
		s, w, r, strings.TrimSpace(chi.URLParam(r, "id")), true, svc.SupportsTags(),
		"missing_tag_id", "tags_unsupported", "Configured storage repository does not support tags",
		"tag_not_found", "Tag not found",
		func(scopedOrg, id string) (*domain.Tag, error) { return svc.ResolveTag(r.Context(), scopedOrg, id) },
		func(t *domain.Tag) string { return t.OrgID },
	)
	if !ok || !verifyExplicitOrgMatch(w, r, existing.OrgID, nil) {
		return
	}
	if err := svc.DeleteTag(r.Context(), existing); err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{adminStatusDeleted: true, "id": existing.ID})
}

// --- Model Access Groups (/admin/v1/model-access-groups) ---

func (s *GatewayServer) resolveAuthorizedMAG(w http.ResponseWriter, r *http.Request, id string, write bool) (*domain.ModelAccessGroup, bool) {
	svc := s.quotaAdminService()
	return resolveQuotaScopeResource(
		s, w, r, id, write, svc.SupportsModelAccessGroups(),
		"missing_model_access_group_id", "model_access_groups_unsupported", "Configured storage repository does not support model access groups",
		"model_access_group_not_found", "Model access group not found",
		func(scopedOrg, lookupID string) (*domain.ModelAccessGroup, error) {
			return svc.ResolveModelAccessGroup(r.Context(), scopedOrg, lookupID)
		},
		func(g *domain.ModelAccessGroup) string { return g.OrgID },
	)
}

func (s *GatewayServer) handleAdminUpsertModelAccessGroup(w http.ResponseWriter, r *http.Request) {
	var req controlplane.UpsertModelAccessGroupInput
	if err := decodeAdminJSON(w, r, &req); err != nil {
		httpx.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: errCodeInvalidJSONBody, Message: err.Error()})
		return
	}
	req.OrgID = resolveScopedOrgID(r, req.OrgID)
	if _, ok := s.authorizeAdmin(w, r, req.OrgID, true); !ok {
		return
	}
	group, err := s.quotaAdminService().UpsertModelAccessGroup(r.Context(), req)
	if err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	writeJSON(w, upsertResponseStatus(r), group)
}

func (s *GatewayServer) handleAdminListModelAccessGroups(w http.ResponseWriter, r *http.Request) {
	orgID := resolveScopedOrgID(r, r.URL.Query().Get("org_id"))
	if _, ok := s.authorizeAdmin(w, r, orgID, false); !ok {
		return
	}
	list, err := s.quotaAdminService().ListModelAccessGroups(r.Context(), storage.ModelAccessGroupFilter{
		OrgID:      orgID,
		Name:       strings.TrimSpace(r.URL.Query().Get("name")),
		ActiveOnly: parseActiveOnlyFlag(r),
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

func (s *GatewayServer) handleAdminGetModelAccessGroup(w http.ResponseWriter, r *http.Request) {
	existing, ok := s.resolveAuthorizedMAG(w, r, strings.TrimSpace(chi.URLParam(r, "id")), false)
	if !ok || !verifyExplicitOrgMatch(w, r, existing.OrgID, nil) {
		return
	}
	s.quotaAdminService().HydrateModelAccessGroupMembers(r.Context(), existing)
	writeJSON(w, http.StatusOK, existing)
}

func (s *GatewayServer) handleAdminDeleteModelAccessGroup(w http.ResponseWriter, r *http.Request) {
	existing, ok := s.resolveAuthorizedMAG(w, r, strings.TrimSpace(chi.URLParam(r, "id")), true)
	if !ok || !verifyExplicitOrgMatch(w, r, existing.OrgID, nil) {
		return
	}
	if err := s.quotaAdminService().DeleteModelAccessGroup(r.Context(), existing); err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{adminStatusDeleted: true, "id": existing.ID})
}

func (s *GatewayServer) handleAdminAddModelAccessGroupMember(w http.ResponseWriter, r *http.Request) {
	existing, ok := s.resolveAuthorizedMAG(w, r, strings.TrimSpace(chi.URLParam(r, "id")), true)
	if !ok {
		return
	}
	var req controlplane.AddModelAccessGroupMemberInput
	if err := decodeAdminJSON(w, r, &req); err != nil {
		httpx.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: errCodeInvalidJSONBody, Message: err.Error()})
		return
	}
	if !verifyExplicitOrgMatch(w, r, existing.OrgID, req.OrgID) {
		return
	}
	member, err := s.quotaAdminService().AddModelAccessGroupMember(r.Context(), existing, req)
	if err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, member)
}

func (s *GatewayServer) handleAdminListModelAccessGroupMembers(w http.ResponseWriter, r *http.Request) {
	existing, ok := s.resolveAuthorizedMAG(w, r, strings.TrimSpace(chi.URLParam(r, "id")), false)
	if !ok || !verifyExplicitOrgMatch(w, r, existing.OrgID, nil) {
		return
	}
	members, err := s.quotaAdminService().ListModelAccessGroupMembers(r.Context(), existing.ID)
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

func (s *GatewayServer) handleAdminRemoveModelAccessGroupMember(w http.ResponseWriter, r *http.Request) {
	groupIDParam := strings.TrimSpace(chi.URLParam(r, "id"))
	memberIDParam := strings.TrimSpace(chi.URLParam(r, "memberID"))
	if groupIDParam == "" || memberIDParam == "" {
		httpx.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: "missing_member_id", Message: "group id and memberID are required"})
		return
	}
	existing, ok := s.resolveAuthorizedMAG(w, r, groupIDParam, true)
	if !ok || !verifyExplicitOrgMatch(w, r, existing.OrgID, nil) {
		return
	}
	if err := s.quotaAdminService().RemoveModelAccessGroupMember(r.Context(), existing, strings.TrimSpace(r.URL.Query().Get("member_type")), memberIDParam); err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{adminStatusDeleted: true, "id": memberIDParam})
}
