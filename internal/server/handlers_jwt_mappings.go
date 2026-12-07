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

func (s *GatewayServer) handleAdminCreateJWTMapping(w http.ResponseWriter, r *http.Request) {
	var req controlplane.CreateJWTMappingInput
	if err := decodeAdminJSON(w, r, &req); err != nil {
		httpx.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Message: err.Error()})
		return
	}
	orgID := resolveScopedOrgID(r, strings.TrimSpace(req.OrgID))
	op, ok := s.authorizeAdmin(w, r, orgID, true)
	if !ok {
		return
	}
	mapping, err := s.jwtMappingService().CreateMapping(r.Context(), op, orgID, req)
	if err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, mapping)
}

func (s *GatewayServer) handleAdminListJWTMappings(w http.ResponseWriter, r *http.Request) {
	orgID := resolveScopedOrgID(r, strings.TrimSpace(r.URL.Query().Get("org_id")))
	if _, ok := s.authorizeAdmin(w, r, orgID, false); !ok {
		return
	}
	mappings, err := s.jwtMappingService().ListMappings(r.Context(), orgID)
	if err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	page, total, limit, offset, ok := applyListPagination(w, r, mappings)
	if !ok {
		return
	}
	writePaginatedList(w, page, total, limit, offset)
}

func (s *GatewayServer) handleAdminDeleteJWTMapping(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxAdminRequestBodyBytes)
	id := strings.TrimSpace(chi.URLParam(r, "id"))
	if id == "" {
		httpx.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: "missing_mapping_id", Message: "id is required"})
		return
	}
	existing, err := s.jwtMappingService().LookupMapping(r.Context(), id)
	if err != nil || existing == nil {
		if gwErr, ok := errors.AsType[*domain.GatewayError](err); ok && gwErr.StatusCode == http.StatusNotImplemented {
			httpx.WriteHTTPError(w, gwErr)
			return
		}
		if _, ok := s.authorizeAdmin(w, r, resolveScopedOrgID(r, r.URL.Query().Get("org_id")), true); !ok {
			return
		}
		httpx.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusNotFound, Type: domain.ErrorTypeNotFound, Code: "jwt_mapping_not_found", Message: "JWT key mapping not found"})
		return
	}
	if _, ok := s.authorizeAdmin(w, r, existing.OrgID, true); !ok {
		return
	}
	if !verifyExplicitOrgMatch(w, r, existing.OrgID, nil) {
		return
	}
	if err := s.jwtMappingService().DeleteMapping(r.Context(), existing); err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{adminFieldStatus: adminStatusDeleted, "id": id})
}
