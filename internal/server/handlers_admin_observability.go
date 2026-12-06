package server

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/controlplane"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/httpx"
	"github.com/goroute-ai/ai-gateway-go/internal/mcp/spec"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

func (s *GatewayServer) handleAdminObservabilityMetrics(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.authorizeAdmin(w, r, "", false); !ok {
		return
	}
	writeJSON(w, http.StatusOK, s.collector.Snapshot())
}

func (s *GatewayServer) handleAdminListDeploymentHealth(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.authorizeAdmin(w, r, "", false); !ok {
		return
	}
	page, total, limit, offset, ok := applyListPagination(w, r, s.healthMon.GetReports())
	if !ok {
		return
	}
	writePaginatedList(w, page, total, limit, offset)
}

func (s *GatewayServer) handleAdminProbeDeployments(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.authorizeAdmin(w, r, "", true); !ok {
		return
	}
	reports, err := s.healthMon.ProbeAllNow(r.Context())
	if err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	s.audit(r.Context(), "", "health.deployments.probed", "deployment_health", "all", map[string]any{
		"probed_count": len(reports),
	})
	writeJSON(w, http.StatusOK, map[string]any{listFieldData: reports})
}

func (s *GatewayServer) handleAdminInvalidateCache(w http.ResponseWriter, r *http.Request) {
	var req struct {
		OrgID string `json:"org_id,omitempty"`
		Model string `json:"model,omitempty"`
	}
	if gwErr := decodeAdminJSONOptional(w, r, &req); gwErr != nil {
		httpx.WriteHTTPError(w, gwErr)
		return
	}
	req.OrgID = resolveScopedOrgID(r, req.OrgID)
	if _, ok := s.authorizeAdmin(w, r, req.OrgID, true); !ok {
		return
	}
	purged, nsVer, err := s.respCache.Invalidate(r.Context(), req.OrgID, req.Model)
	if err != nil {
		httpx.WriteHTTPError(w, &domain.GatewayError{
			StatusCode: http.StatusServiceUnavailable,
			Type:       domain.ErrorTypeServer,
			Code:       "cache_invalidation_unavailable",
			Message:    "Response cache invalidation could not update shared state",
		})
		return
	}
	s.invalidateRoutingCaches(r.Context(), storage.InvalidationEvent{
		EntityType: "all",
		EntityID:   req.Model,
		OrgID:      req.OrgID,
	})
	if s.respCache != nil && s.respCache.Type() == config.CacheTypeLocal && s.redisFabric != nil {
		s.redisFabric.PublishInvalidation(r.Context(), storage.InvalidationEvent{
			EntityType: "response_cache",
			EntityID:   req.Model,
			OrgID:      req.OrgID,
		})
	}
	s.audit(r.Context(), req.OrgID, "cache.invalidated", "response_cache", "global", map[string]any{
		"org_id":               req.OrgID,
		authzResourceTypeModel: req.Model,
		"purged_entries":       purged,
		"namespace_version":    nsVer,
	})
	writeJSON(w, http.StatusOK, map[string]any{
		adminFieldStatus:    "invalidated",
		"purged_entries":    purged,
		"namespace_version": nsVer,
	})
}

func (s *GatewayServer) handleAdminSpendSummary(w http.ResponseWriter, r *http.Request) {
	orgID := resolveScopedOrgID(r, r.URL.Query().Get("org_id"))
	teamID := resolveScopedTeamID(r, r.URL.Query().Get("team_id"))
	if _, ok := s.authorizeTeamAdmin(w, r, orgID, teamID, false); !ok {
		return
	}
	window, err := s.spendSummaryWindow(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	sum, err := s.analyticsService().GetSpendSummary(r.Context(), orgID, teamID, window)
	if err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, sum)
}

func (s *GatewayServer) spendSummaryWindow(r *http.Request) (storage.SpendSummaryWindow, error) {
	var window storage.SpendSummaryWindow
	if raw := strings.TrimSpace(r.URL.Query().Get("start")); raw != "" {
		start, err := time.Parse(time.RFC3339, raw)
		if err != nil {
			return storage.SpendSummaryWindow{}, errors.New("invalid start query parameter: must be RFC 3339")
		}
		window.Start = start
	}
	if raw := strings.TrimSpace(r.URL.Query().Get("end")); raw != "" {
		end, err := time.Parse(time.RFC3339, raw)
		if err != nil {
			return storage.SpendSummaryWindow{}, errors.New("invalid end query parameter: must be RFC 3339")
		}
		window.End = end
	}
	maxDays := 0
	if s.cfg != nil {
		maxDays = s.cfg.FinOps.MaxSummaryWindowDays
	}
	return storage.NormalizeSpendSummaryWindow(window, maxDays, time.Now().UTC())
}

func (s *GatewayServer) handleAdminSpendLogs(w http.ResponseWriter, r *http.Request) {
	orgID := resolveScopedOrgID(r, r.URL.Query().Get("org_id"))
	teamID := resolveScopedTeamID(r, r.URL.Query().Get("team_id"))
	if _, ok := s.authorizeTeamAdmin(w, r, orgID, teamID, false); !ok {
		return
	}
	limit, offset, pagErr := parseListPagination(r)
	if pagErr != nil {
		writePaginationError(w, pagErr)
		return
	}
	fetchLimit := min(limit+offset, MaxListLimit+MaxListLimit)
	logs, err := s.analyticsService().ListSpendLogs(r.Context(), orgID, teamID, fetchLimit)
	if err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	page, total := paginateSlice(logs, limit, offset)
	writePaginatedList(w, page, total, limit, offset)
}

func (s *GatewayServer) handleAdminAuditLogs(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	orgID := resolveScopedOrgID(r, q.Get("org_id"))
	if _, ok := s.authorizeAdmin(w, r, orgID, false); !ok {
		return
	}
	limit, _ := strconv.Atoi(q.Get("limit"))
	filter := domain.AuditLogFilter{
		OrgID:      orgID,
		ActorID:    strings.TrimSpace(q.Get("actor_id")),
		Action:     strings.TrimSpace(q.Get("action")),
		Resource:   strings.TrimSpace(q.Get("resource")),
		ResourceID: strings.TrimSpace(q.Get("resource_id")),
		Cursor:     strings.TrimSpace(q.Get("cursor")),
		Limit:      limit,
	}
	if rawSince := strings.TrimSpace(q.Get("since")); rawSince != "" {
		ts, err := time.Parse(time.RFC3339, rawSince)
		if err != nil {
			httpx.WriteHTTPError(w, &domain.GatewayError{
				StatusCode: http.StatusBadRequest,
				Type:       domain.ErrorTypeInvalidRequest,
				Code:       "invalid_since_timestamp",
				Message:    "since must be an RFC3339 timestamp",
			})
			return
		}
		filter.Since = &ts
	}
	if rawUntil := strings.TrimSpace(q.Get("until")); rawUntil != "" {
		ts, err := time.Parse(time.RFC3339, rawUntil)
		if err != nil {
			httpx.WriteHTTPError(w, &domain.GatewayError{
				StatusCode: http.StatusBadRequest,
				Type:       domain.ErrorTypeInvalidRequest,
				Code:       "invalid_until_timestamp",
				Message:    "until must be an RFC3339 timestamp",
			})
			return
		}
		filter.Until = &ts
	}
	logs, nextCursor, err := s.analyticsService().ListAuditLogs(r.Context(), filter)
	if err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	resp := map[string]any{listFieldData: logs}
	if nextCursor != "" {
		resp["next_cursor"] = nextCursor
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *GatewayServer) handleAdminGetConfig(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.authorizeAdmin(w, r, "", false); !ok {
		return
	}
	out := controlplane.SanitizeRuntimeConfig(s.cfg)
	if mcpMap, ok := out["mcp"].(map[string]any); ok && s.mcpHub != nil {
		rs := s.mcpHub.RuntimeSettings()
		mcpMap["active_protocol_version"] = rs.ActiveProtocolVersion
		mcpMap["strict_schema_validation"] = rs.StrictSchemaValidation
		mcpMap["supported_versions"] = spec.SupportedVersions()
	}
	writeJSON(w, http.StatusOK, out)
}
