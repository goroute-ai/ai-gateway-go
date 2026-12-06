package server

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/guardrails"
	"github.com/goroute-ai/ai-gateway-go/internal/httpx"
	"github.com/goroute-ai/ai-gateway-go/internal/observability"
)

// telemeteredGuardrailDriver wraps any guardrails.Driver so every Evaluate call emits
// scrubbed OTEL `guardrail.evaluate` child spans and low-cardinality OTLP metrics.
type telemeteredGuardrailDriver struct {
	server *GatewayServer
	def    *domain.GuardrailDefinition
	inner  guardrails.Driver
}

func (d *telemeteredGuardrailDriver) Name() string {
	if d.inner != nil {
		return d.inner.Name()
	}
	if d.def != nil {
		return d.def.Name
	}
	return "unknown"
}

func (d *telemeteredGuardrailDriver) SupportedHooks() []domain.GuardrailHook {
	if d.inner == nil {
		return nil
	}
	return d.inner.SupportedHooks()
}

func (d *telemeteredGuardrailDriver) Evaluate(ctx context.Context, input *domain.GuardrailEvalInput) (*domain.GuardrailEvalResult, error) {
	gName := d.Name()
	if d.def != nil && strings.TrimSpace(d.def.Name) != "" {
		gName = d.def.Name
	}
	hookStr := string(domain.GuardrailHookPreCall)
	if input != nil && input.Hook != "" {
		hookStr = string(input.Hook)
	}

	spanCtx, span := observability.StartGuardrailEvaluateSpan(ctx, d.server.tracer, gName, hookStr)
	started := time.Now()
	res, err := d.inner.Evaluate(spanCtx, input)
	latencyMs := time.Since(started).Milliseconds()

	decision := string(domain.GuardrailDecisionAllow)
	isErr := err != nil
	var cats []string
	if res != nil {
		if res.Decision != "" {
			decision = string(res.Decision)
		}
		if res.ErrorMessage != "" && err == nil && res.Decision != domain.GuardrailDecisionBlock {
			isErr = true
		}
		for _, v := range res.Violations {
			if v.Category != "" {
				cats = append(cats, v.Category)
			} else if v.Rule != "" {
				cats = append(cats, v.Rule)
			}
		}
	}
	if isErr && len(cats) == 0 {
		cats = append(cats, "evaluation_error")
	}

	observability.FinishGuardrailEvaluateSpan(span, decision, cats, latencyMs, isErr)
	if d.server != nil && d.server.collector != nil {
		d.server.collector.RecordGuardrailEvaluation(observability.GuardrailObservation{
			GuardrailName: gName,
			Hook:          hookStr,
			Decision:      decision,
			LatencyMs:     latencyMs,
			IsError:       isErr,
		})
	}
	return res, err
}

func (s *GatewayServer) wrapGuardrailDriverLookup(base guardrails.DriverLookup) guardrails.DriverLookup {
	return func(ctx context.Context, cfg guardrails.DriverConfig) (guardrails.Driver, error) {
		drv, err := base(ctx, cfg)
		if err != nil || drv == nil {
			return drv, err
		}
		return &telemeteredGuardrailDriver{
			server: s,
			def:    cfg.Definition,
			inner:  drv,
		}, nil
	}
}

func (s *GatewayServer) seedGuardrailsFromConfig(ctx context.Context) error {
	if s == nil || s.cfg == nil || len(s.cfg.Guardrails.Definitions) == 0 {
		return nil
	}
	defs := make([]guardrails.SeedDefinitionInput, 0, len(s.cfg.Guardrails.Definitions))
	for _, d := range s.cfg.Guardrails.Definitions {
		defs = append(defs, guardrails.SeedDefinitionInput{
			ID:         d.ID,
			OrgID:      d.OrgID,
			Name:       d.Name,
			Provider:   d.Provider,
			EventHooks: d.EventHooks,
			Enabled:    d.Enabled,
			TimeoutMs:  d.TimeoutMs,
			FailOpen:   d.FailOpen,
			Precedence: d.Precedence,
			Config:     d.Config,
			Secrets:    d.Secrets,
		})
	}
	return s.guardrailAdminService().SeedDefinitions(ctx, s.cfg.Auth.DefaultOrgID, defs)
}

func (s *GatewayServer) validateGuardrailOutboundURL(op *domain.OperatorContext, fieldLabel, rawURL string) *domain.GatewayError {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return nil
	}
	parsed, err := url.Parse(trimmed)
	if err != nil || parsed.Host == "" {
		return &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "invalid_guardrail_url",
			Message:    fmt.Sprintf("guardrail %s must be a valid URL with host", fieldLabel),
		}
	}
	if s.netPolicy != nil {
		if err := s.netPolicy.ValidateURL(parsed); err != nil {
			return &domain.GatewayError{
				StatusCode: http.StatusBadRequest,
				Type:       domain.ErrorTypeInvalidRequest,
				Code:       "guardrail_url_ssrf_blocked",
				Message:    fmt.Sprintf("guardrail %s rejected by outbound network security policy: %v", fieldLabel, err),
			}
		}
	}
	if gwErr := s.authorizeCustomBaseURL(op, parsed.String()); gwErr != nil {
		return gwErr
	}
	return nil
}

func (s *GatewayServer) requestGuardrailAuthorizer(r *http.Request) guardrails.AdminAuthorizer {
	return func(orgID string, write bool) (*domain.OperatorContext, error) {
		return s.checkAdminAuth(r, orgID, write)
	}
}

func (s *GatewayServer) handleAdminCreateGuardrailDefinition(w http.ResponseWriter, r *http.Request) {
	orgID := chi.URLParam(r, "orgID")
	var req guardrails.DefinitionWriteInput
	if err := decodeAdminJSON(w, r, &req); err != nil {
		httpx.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Message: err.Error()})
		return
	}
	dto, err := s.guardrailAdminService().CreateDefinition(r.Context(), orgID, req, s.requestGuardrailAuthorizer(r))
	if err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, dto)
}

func (s *GatewayServer) handleAdminListGuardrailDefinitions(w http.ResponseWriter, r *http.Request) {
	orgID := chi.URLParam(r, "orgID")
	onlyEnabled := strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("enabled")), "true")
	out, err := s.guardrailAdminService().ListDefinitions(r.Context(), orgID, onlyEnabled, s.requestGuardrailAuthorizer(r))
	if err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	page, total, limit, offset, ok := applyListPagination(w, r, out)
	if !ok {
		return
	}
	writePaginatedList(w, page, total, limit, offset)
}

func (s *GatewayServer) handleAdminGetGuardrailDefinition(w http.ResponseWriter, r *http.Request) {
	dto, err := s.guardrailAdminService().GetDefinition(r.Context(), chi.URLParam(r, "guardrailID"), s.requestGuardrailAuthorizer(r))
	if err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, dto)
}

func (s *GatewayServer) handleAdminUpdateGuardrailDefinition(w http.ResponseWriter, r *http.Request) {
	var req guardrails.DefinitionWriteInput
	if err := decodeAdminJSON(w, r, &req); err != nil {
		httpx.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Message: err.Error()})
		return
	}
	dto, err := s.guardrailAdminService().UpdateDefinition(r.Context(), chi.URLParam(r, "guardrailID"), req, s.requestGuardrailAuthorizer(r))
	if err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, dto)
}

func (s *GatewayServer) handleAdminDeleteGuardrailDefinition(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "guardrailID")
	if err := s.guardrailAdminService().DeleteDefinition(r.Context(), id, s.requestGuardrailAuthorizer(r)); err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "id": id})
}

func (s *GatewayServer) handleAdminSimulateGuardrails(w http.ResponseWriter, r *http.Request) {
	orgID := chi.URLParam(r, "orgID")
	var req guardrails.SimulateInput
	if err := decodeAdminJSON(w, r, &req); err != nil {
		httpx.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Message: err.Error()})
		return
	}
	res, err := s.guardrailAdminService().Simulate(r.Context(), orgID, req, s.requestGuardrailAuthorizer(r))
	if err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"allowed":         res.Allowed,
		"blocked":         res.Blocked,
		"decision":        res.Decision,
		"action":          res.Action,
		"applied_action":  res.AppliedAction,
		"redacted":        res.Redacted,
		"redacted_text":   res.RedactedText,
		"redacted_prompt": res.RedactedText,
		"violations":      res.Violations,
		"error_message":   res.ErrorMessage,
		"effective_mode":  res.EffectiveMode,
	})
}
