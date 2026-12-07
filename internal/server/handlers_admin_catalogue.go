package server

import (
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/goroute-ai/ai-gateway-go/internal/auth"
	"github.com/goroute-ai/ai-gateway-go/internal/controlplane"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/httpx"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

func (s *GatewayServer) handleAdminListCatalogue(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.authorizeAdmin(w, r, "", false); !ok {
		return
	}
	models, err := s.catalogueService().ListModels(r.Context())
	if err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	page, total, limit, offset, ok := applyListPagination(w, r, emptySliceIfNil(models))
	if !ok {
		return
	}
	writePaginatedList(w, page, total, limit, offset)
}

func (s *GatewayServer) handleAdminTriggerDiscoverySync(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.authorizeAdmin(w, r, "", true); !ok {
		return
	}
	report, err := s.discovery.SyncNow(r.Context())
	if err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	s.invalidateRoutingCaches(r.Context(), storage.InvalidationEvent{EntityType: "global_model", EntityID: "sync"})
	s.audit(r.Context(), "", "catalogue.discovery.synced", "catalogue", "global", map[string]any{
		"report": report,
	})
	writeJSON(w, http.StatusOK, report)
}

func (s *GatewayServer) handleAdminImportCatalogue(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.authorizeAdmin(w, r, "", true); !ok {
		return
	}
	if r.Body != nil {
		raw, err := io.ReadAll(io.LimitReader(r.Body, 4096))
		if err == nil {
			trimmed := strings.TrimSpace(string(raw))
			if trimmed != "" && trimmed != "{}" {
				httpx.WriteHTTPError(w, &domain.GatewayError{
					StatusCode: http.StatusBadRequest,
					Type:       domain.ErrorTypeInvalidRequest,
					Code:       "import_body_not_supported",
					Message:    "POST /admin/v1/catalogue/import refreshes the built-in provider registry and does not accept a custom model payload; use POST /admin/v1/catalogue/models to create custom models",
				})
				return
			}
		}
	}
	targetProv := domain.ProviderType(strings.ToLower(strings.TrimSpace(r.URL.Query().Get(adminFieldProvider))))
	res := s.catalogueService().ImportCatalogue(r.Context(), targetProv)
	writeJSON(w, http.StatusOK, map[string]any{
		"imported":           res.Imported,
		"preserved_verified": res.PreservedVerified,
		adminFieldProvider:   res.Provider,
		"total":              res.Total,
	})
}

func (s *GatewayServer) handleAdminCreateCatalogueModel(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.authorizeAdmin(w, r, "", true); !ok {
		return
	}
	var req controlplane.CatalogueModelRequest
	if gwErr := decodeAdminJSONStrict(w, r, &req); gwErr != nil {
		httpx.WriteHTTPError(w, gwErr)
		return
	}
	changedBy := "admin"
	if op := auth.OperatorFromContext(r.Context()); op != nil && strings.TrimSpace(op.ActorID) != "" {
		changedBy = op.ActorID
	}
	gm, err := s.catalogueService().CreateModel(r.Context(), req, changedBy)
	if err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, gm)
}

func resolveCatalogueModelIDParam(r *http.Request) string {
	raw := chi.URLParam(r, "id")
	if raw == "" {
		raw = r.URL.Query().Get("id")
	}
	if decoded, err := url.PathUnescape(raw); err == nil {
		raw = decoded
	}
	return strings.TrimSpace(raw)
}

func (s *GatewayServer) handleAdminUpdateCatalogueModel(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.authorizeAdmin(w, r, "", true); !ok {
		return
	}
	modelID := resolveCatalogueModelIDParam(r)
	var req controlplane.CatalogueModelRequest
	if gwErr := decodeAdminJSONStrict(w, r, &req); gwErr != nil {
		httpx.WriteHTTPError(w, gwErr)
		return
	}
	changedBy := "admin"
	if op := auth.OperatorFromContext(r.Context()); op != nil && strings.TrimSpace(op.ActorID) != "" {
		changedBy = op.ActorID
	}
	updated, err := s.catalogueService().UpdateModel(r.Context(), modelID, req, changedBy)
	if err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

func (s *GatewayServer) handleAdminDeleteCatalogueModel(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.authorizeAdmin(w, r, "", true); !ok {
		return
	}
	modelID := resolveCatalogueModelIDParam(r)
	deprecated, err := s.catalogueService().DeprecateModel(r.Context(), modelID)
	if err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		adminFieldStatus:       "deprecated",
		"id":                   deprecated.ID,
		authzResourceTypeModel: deprecated,
	})
}

func (s *GatewayServer) handleAdminListStaleCatalogueModels(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.authorizeAdmin(w, r, "", false); !ok {
		return
	}
	days := 90
	if rawDays := strings.TrimSpace(r.URL.Query().Get("days")); rawDays != "" {
		parsed, err := strconv.Atoi(rawDays)
		if err != nil || parsed < 1 {
			httpx.WriteHTTPError(w, &domain.GatewayError{
				StatusCode: http.StatusBadRequest,
				Type:       domain.ErrorTypeInvalidRequest,
				Code:       "invalid_days_parameter",
				Message:    "days query parameter must be an integer >= 1",
			})
			return
		}
		days = parsed
	}
	stale, err := s.catalogueService().ListStaleModels(r.Context(), days)
	if err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	page, total, limit, offset, ok := applyListPagination(w, r, stale)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"threshold_days": days,
		"count":          total,
		listFieldData:    page,
		listFieldTotal:   total,
		listFieldLimit:   limit,
		listFieldOffset:  offset,
	})
}

func (s *GatewayServer) handleAdminUpdateModelPricing(w http.ResponseWriter, r *http.Request) {
	op, ok := s.authorizeAdmin(w, r, "", true)
	if !ok {
		return
	}
	var req controlplane.UpdatePricingInput
	if err := decodeAdminJSON(w, r, &req); err != nil {
		httpx.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Message: err.Error()})
		return
	}
	gm, hist, err := s.catalogueService().UpdatePricing(r.Context(), op, req)
	if err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		authzResourceTypeModel: gm,
		"history":              hist,
	})
}

func (s *GatewayServer) handleAdminListModelPricingHistory(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.authorizeAdmin(w, r, "", false); !ok {
		return
	}
	modelID := r.URL.Query().Get("global_model_id")
	hist, err := s.catalogueService().ListPricingHistory(r.Context(), modelID)
	if err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	page, total, limit, offset, ok := applyListPagination(w, r, hist)
	if !ok {
		return
	}
	writePaginatedList(w, page, total, limit, offset)
}
