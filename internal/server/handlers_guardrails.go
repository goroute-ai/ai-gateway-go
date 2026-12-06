package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/goroute-ai/ai-gateway-go/internal/auth"
	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/guardrails"
	"github.com/goroute-ai/ai-gateway-go/internal/httpx"
	"github.com/goroute-ai/ai-gateway-go/internal/observability"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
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

func (s *GatewayServer) recordGuardrailAuditHook(
	ctx context.Context,
	hook domain.GuardrailHook,
	prc guardrails.PipelineRequestContext,
	res *domain.GuardrailEvalResult,
) {
	if s == nil || res == nil || s.repo == nil || prc.OrgID == "" {
		return
	}
	logAuditPersistenceError(ctx, s.repo.RecordAuditLog(ctx, &domain.AuditLog{
		OrgID:      prc.OrgID,
		ActorID:    prc.VirtualKeyID,
		Action:     "guardrail.evaluated",
		Resource:   string(hook),
		ResourceID: prc.RequestID,
		Details:    buildGuardrailEvalAuditDetails(hook, prc.TraceID, prc.Model, res),
	}))
}

// --- Startup YAML Seeding ---

func (s *GatewayServer) seedGuardrailsFromConfig(ctx context.Context) error {
	if s == nil || s.repo == nil || len(s.cfg.Guardrails.Definitions) == 0 {
		return nil
	}

	defaultOrgID := strings.TrimSpace(s.cfg.Auth.DefaultOrgID)
	if defaultOrgID == "" {
		defaultOrgID = "org_default"
	}

	ensureOrg := func(orgID string) error {
		if _, err := s.repo.GetOrganization(ctx, orgID); err == nil {
			return nil
		}
		name := "Default Organization"
		slug := "default"
		if orgID != defaultOrgID {
			name = orgID
			slug = strings.ToLower(strings.ReplaceAll(orgID, "_", "-"))
		}
		return s.repo.CreateOrganization(ctx, &domain.Organization{
			ID:       orgID,
			Name:     name,
			Slug:     slug,
			IsActive: true,
		})
	}

	for _, defCfg := range s.cfg.Guardrails.Definitions {
		orgID := strings.TrimSpace(defCfg.OrgID)
		if orgID == "" {
			orgID = defaultOrgID
		}
		if err := ensureOrg(orgID); err != nil {
			return fmt.Errorf("ensure org %q for seeded guardrail %q: %w", orgID, defCfg.Name, err)
		}

		defID := strings.TrimSpace(defCfg.ID)
		if defID == "" {
			defID = deterministicSeedID("gr", orgID, defCfg.Name, defCfg.Provider)
		}

		enabled := true
		if defCfg.Enabled != nil {
			enabled = *defCfg.Enabled
		}

		hooks := make([]domain.GuardrailHook, 0, len(defCfg.EventHooks))
		for _, h := range defCfg.EventHooks {
			if trimmed := strings.TrimSpace(h); trimmed != "" {
				hooks = append(hooks, domain.GuardrailHook(trimmed))
			}
		}

		existingDefs, err := s.repo.ListGuardrailDefinitions(ctx, orgID, false)
		if err != nil {
			return fmt.Errorf("list guardrails for seeding %q: %w", defCfg.Name, err)
		}
		trimmedName := strings.TrimSpace(defCfg.Name)
		trimmedProvider := strings.TrimSpace(defCfg.Provider)
		var matched *domain.GuardrailDefinition
		for _, ex := range existingDefs {
			if ex.ID == defID || (ex.Name == trimmedName && ex.Provider == trimmedProvider) {
				matched = ex
				break
			}
		}
		if matched != nil {
			defID = matched.ID
		}

		encSecrets, encDEK, err := s.encryptGuardrailSecretsMap(orgID, defID, defCfg.Secrets, true)
		if err != nil {
			return fmt.Errorf("encrypt secrets for seeded guardrail %q: %w", defCfg.Name, err)
		}

		now := time.Now().UTC()
		def := &domain.GuardrailDefinition{
			ID:               defID,
			OrgID:            orgID,
			Name:             trimmedName,
			Provider:         trimmedProvider,
			EventHooks:       hooks,
			Enabled:          enabled,
			TimeoutMs:        defCfg.TimeoutMs,
			FailOpen:         defCfg.FailOpen,
			Precedence:       defCfg.Precedence,
			Config:           resolveSeededGuardrailConfig(defCfg.Config),
			EncryptedSecrets: encSecrets,
			EncryptedDEK:     encDEK,
			CreatedAt:        now,
			UpdatedAt:        now,
		}

		if matched != nil {
			def.CreatedAt = matched.CreatedAt
			if def.EncryptedSecrets == "" {
				def.EncryptedSecrets = matched.EncryptedSecrets
				def.EncryptedDEK = matched.EncryptedDEK
			}
			if err := s.repo.UpdateGuardrailDefinition(ctx, def); err != nil {
				return fmt.Errorf("update seeded guardrail %q: %w", def.Name, err)
			}
		} else {
			if err := s.repo.CreateGuardrailDefinition(ctx, def); err != nil {
				return fmt.Errorf("create seeded guardrail %q: %w", def.Name, err)
			}
		}
	}
	return nil
}

func deterministicSeedID(prefix string, parts ...string) string {
	h := sha256.New()
	for _, p := range parts {
		_, _ = h.Write([]byte(p))
		_, _ = h.Write([]byte{0})
	}
	return prefix + "_" + hex.EncodeToString(h.Sum(nil))[:16]
}

func resolveEnvAnyValue(v any) any {
	switch tv := v.(type) {
	case string:
		return config.ResolveEnvValue(tv)
	case map[string]string:
		out := make(map[string]string, len(tv))
		for k, sv := range tv {
			out[k] = config.ResolveEnvValue(sv)
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(tv))
		for k, mv := range tv {
			out[k] = resolveEnvAnyValue(mv)
		}
		return out
	default:
		return v
	}
}

// resolveSeededGuardrailConfig expands environment variable references strictly for
// operator-authored startup YAML guardrail definitions. Runtime API writes never call this.
func resolveSeededGuardrailConfig(src map[string]any) map[string]any {
	if src == nil {
		return nil
	}
	out := make(map[string]any, len(src))
	for k, v := range src {
		lower := strings.ToLower(strings.TrimSpace(k))
		if lower == "headers" || isGuardrailSecretKey(lower) {
			out[k] = resolveEnvAnyValue(v)
			continue
		}
		out[k] = v
	}
	return out
}

func (s *GatewayServer) encryptGuardrailSecretsMap(orgID, defID string, secrets map[string]any, resolveEnv bool) (string, string, error) {
	if len(secrets) == 0 {
		return "", "", nil
	}
	if s.vault == nil {
		return "", "", errors.New("vault is not configured to encrypt guardrail secrets")
	}
	resolved := make(map[string]any, len(secrets))
	for k, v := range secrets {
		if resolveEnv {
			resolved[k] = resolveEnvAnyValue(v)
			continue
		}
		resolved[k] = v
	}
	rawJSON, err := json.Marshal(resolved)
	if err != nil {
		return "", "", err
	}
	return s.vault.EncryptStringWithAAD(string(rawJSON), auth.BuildVaultAAD("guardrail_definitions", "encrypted_secrets", orgID, defID))
}

func isGuardrailSecretKey(lowerKey string) bool {
	switch lowerKey {
	case "api_key", "api-key", "openai_api_key", "bearer_token", "token", "secret", "auth_secret", "auth_token", "authorization", "proxy-authorization", "cookie", "x-api-key", "x-goog-api-key", "x-auth-token", "x-vault-token":
		return true
	default:
		return false
	}
}

func isGuardrailURLKey(lowerKey string) bool {
	switch lowerKey {
	case "url", "endpoint", "base_url", "api_base":
		return true
	default:
		return false
	}
}

const maxGuardrailConfigDepth = 12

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

func sanitizeGuardrailConfigForResponse(cfg map[string]any) map[string]any {
	if cfg == nil {
		return nil
	}
	res, _ := sanitizeGuardrailValue(cfg, 0).(map[string]any)
	return res
}

func sanitizeGuardrailValue(v any, depth int) any {
	if depth > maxGuardrailConfigDepth {
		return "[REDACTED]"
	}
	switch val := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(val))
		for k, elem := range val {
			lower := strings.ToLower(strings.TrimSpace(k))
			if isGuardrailSecretKey(lower) {
				out[k] = "[REDACTED]"
				continue
			}
			if lower == "headers" {
				out[k] = redactGuardrailHeadersValue(elem)
				continue
			}
			out[k] = sanitizeGuardrailValue(elem, depth+1)
		}
		return out
	case map[string]string:
		out := make(map[string]string, len(val))
		for k, elem := range val {
			lower := strings.ToLower(strings.TrimSpace(k))
			if isGuardrailSecretKey(lower) {
				out[k] = "[REDACTED]"
				continue
			}
			out[k] = elem
		}
		return out
	case []any:
		out := make([]any, len(val))
		for i, elem := range val {
			out[i] = sanitizeGuardrailValue(elem, depth+1)
		}
		return out
	default:
		return v
	}
}

func redactGuardrailHeadersValue(v any) any {
	switch hm := v.(type) {
	case map[string]any:
		redacted := make(map[string]any, len(hm))
		for hk := range hm {
			redacted[hk] = "[REDACTED]"
		}
		return redacted
	case map[string]string:
		redacted := make(map[string]string, len(hm))
		for hk := range hm {
			redacted[hk] = "[REDACTED]"
		}
		return redacted
	default:
		return "[REDACTED]"
	}
}

func (s *GatewayServer) validateGuardrailDefinitionConfig(op *domain.OperatorContext, cfg map[string]any) *domain.GatewayError {
	return s.validateGuardrailDefinitionConfigDepth(op, cfg, 0)
}

func (s *GatewayServer) validateGuardrailConfigValueDepth(op *domain.OperatorContext, v any, depth int) *domain.GatewayError {
	if depth > maxGuardrailConfigDepth {
		return &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "invalid_guardrail_config",
			Message:    "guardrail config nesting exceeds maximum allowed depth",
		}
	}
	switch nested := v.(type) {
	case map[string]any:
		return s.validateGuardrailDefinitionConfigDepth(op, nested, depth)
	case map[string]string:
		converted := make(map[string]any, len(nested))
		for k, sv := range nested {
			converted[k] = sv
		}
		return s.validateGuardrailDefinitionConfigDepth(op, converted, depth)
	case []any:
		for _, elem := range nested {
			if gwErr := s.validateGuardrailConfigValueDepth(op, elem, depth+1); gwErr != nil {
				return gwErr
			}
		}
	}
	return nil
}

func (s *GatewayServer) validateGuardrailDefinitionConfigDepth(op *domain.OperatorContext, cfg map[string]any, depth int) *domain.GatewayError {
	if len(cfg) == 0 {
		return nil
	}
	if depth > maxGuardrailConfigDepth {
		return &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "invalid_guardrail_config",
			Message:    "guardrail config nesting exceeds maximum allowed depth",
		}
	}
	for k, v := range cfg {
		lower := strings.ToLower(strings.TrimSpace(k))
		if isGuardrailSecretKey(lower) {
			return &domain.GatewayError{
				StatusCode: http.StatusBadRequest,
				Type:       domain.ErrorTypeInvalidRequest,
				Code:       "secret_in_config_forbidden",
				Message:    fmt.Sprintf("guardrail config key %q contains a secret and must be stored in the encrypted secrets field instead", k),
			}
		}
		if lower == "headers" {
			hdrs := make(map[string]string)
			switch hm := v.(type) {
			case map[string]any:
				for hk, hv := range hm {
					hl := strings.ToLower(strings.TrimSpace(hk))
					if isGuardrailSecretKey(hl) {
						return &domain.GatewayError{
							StatusCode: http.StatusBadRequest,
							Type:       domain.ErrorTypeInvalidRequest,
							Code:       "secret_in_config_forbidden",
							Message:    fmt.Sprintf("guardrail config header %q must be stored in the encrypted secrets.headers field instead", hk),
						}
					}
					if sv, ok := hv.(string); ok {
						hdrs[hk] = sv
					}
				}
			case map[string]string:
				for hk, hv := range hm {
					hl := strings.ToLower(strings.TrimSpace(hk))
					if isGuardrailSecretKey(hl) {
						return &domain.GatewayError{
							StatusCode: http.StatusBadRequest,
							Type:       domain.ErrorTypeInvalidRequest,
							Code:       "secret_in_config_forbidden",
							Message:    fmt.Sprintf("guardrail config header %q must be stored in the encrypted secrets.headers field instead", hk),
						}
					}
					hdrs[hk] = hv
				}
			}
			if gwErr := validateCredentialHeaders(hdrs); gwErr != nil {
				return gwErr
			}
			continue
		}
		if isGuardrailURLKey(lower) {
			if rawURL, ok := v.(string); ok {
				if gwErr := s.validateGuardrailOutboundURL(op, fmt.Sprintf("config %q", k), rawURL); gwErr != nil {
					return gwErr
				}
			}
			continue
		}
		if gwErr := s.validateGuardrailConfigValueDepth(op, v, depth+1); gwErr != nil {
			return gwErr
		}
	}
	return nil
}

func (s *GatewayServer) validateGuardrailDefinitionSecrets(op *domain.OperatorContext, secrets map[string]any) *domain.GatewayError {
	return s.validateGuardrailDefinitionSecretsDepth(op, secrets, 0)
}

func (s *GatewayServer) validateGuardrailSecretsValueDepth(op *domain.OperatorContext, v any, depth int) *domain.GatewayError {
	if depth > maxGuardrailConfigDepth {
		return &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "invalid_guardrail_secrets",
			Message:    "guardrail secrets nesting exceeds maximum allowed depth",
		}
	}
	switch nested := v.(type) {
	case map[string]any:
		return s.validateGuardrailDefinitionSecretsDepth(op, nested, depth)
	case map[string]string:
		converted := make(map[string]any, len(nested))
		for k, sv := range nested {
			converted[k] = sv
		}
		return s.validateGuardrailDefinitionSecretsDepth(op, converted, depth)
	case []any:
		for _, elem := range nested {
			if gwErr := s.validateGuardrailSecretsValueDepth(op, elem, depth+1); gwErr != nil {
				return gwErr
			}
		}
	}
	return nil
}

func (s *GatewayServer) validateGuardrailDefinitionSecretsDepth(op *domain.OperatorContext, secrets map[string]any, depth int) *domain.GatewayError {
	if len(secrets) == 0 {
		return nil
	}
	if depth > maxGuardrailConfigDepth {
		return &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "invalid_guardrail_secrets",
			Message:    "guardrail secrets nesting exceeds maximum allowed depth",
		}
	}
	for k, v := range secrets {
		lower := strings.ToLower(strings.TrimSpace(k))
		if isGuardrailURLKey(lower) {
			if rawURL, ok := v.(string); ok {
				if gwErr := s.validateGuardrailOutboundURL(op, fmt.Sprintf("secrets %q", k), rawURL); gwErr != nil {
					return gwErr
				}
			}
			continue
		}
		if gwErr := s.validateGuardrailSecretsValueDepth(op, v, depth+1); gwErr != nil {
			return gwErr
		}
	}
	return nil
}

// --- DTOs & Secret Redaction ---

type guardrailDefinitionDTO struct {
	ID         string                 `json:"id"`
	OrgID      string                 `json:"org_id"`
	Name       string                 `json:"name"`
	Provider   string                 `json:"provider"`
	EventHooks []domain.GuardrailHook `json:"event_hooks,omitempty"`
	Enabled    bool                   `json:"enabled"`
	TimeoutMs  int                    `json:"timeout_ms,omitempty"`
	FailOpen   bool                   `json:"fail_open"`
	Precedence int                    `json:"precedence"`
	Config     map[string]any         `json:"config,omitempty"`
	HasSecrets bool                   `json:"has_secrets"`
	CreatedAt  time.Time              `json:"created_at"`
	UpdatedAt  time.Time              `json:"updated_at"`
}

func toGuardrailDefinitionDTO(def *domain.GuardrailDefinition) guardrailDefinitionDTO {
	return guardrailDefinitionDTO{
		ID:         def.ID,
		OrgID:      def.OrgID,
		Name:       def.Name,
		Provider:   def.Provider,
		EventHooks: def.EventHooks,
		Enabled:    def.Enabled,
		TimeoutMs:  def.TimeoutMs,
		FailOpen:   def.FailOpen,
		Precedence: def.Precedence,
		Config:     sanitizeGuardrailConfigForResponse(def.Config),
		HasSecrets: strings.TrimSpace(def.EncryptedSecrets) != "",
		CreatedAt:  def.CreatedAt,
		UpdatedAt:  def.UpdatedAt,
	}
}

type guardrailDefinitionWriteRequest struct {
	ID         string                 `json:"id,omitempty"`
	Name       string                 `json:"name"`
	Provider   string                 `json:"provider"`
	EventHooks []domain.GuardrailHook `json:"event_hooks,omitempty"`
	Enabled    *bool                  `json:"enabled,omitempty"`
	TimeoutMs  int                    `json:"timeout_ms,omitempty"`
	FailOpen   bool                   `json:"fail_open"`
	Precedence int                    `json:"precedence"`
	Config     map[string]any         `json:"config,omitempty"`
	Secrets    map[string]any         `json:"secrets,omitempty"`
}

func (s *GatewayServer) validateGuardrailProvider(provider string) error {
	clean := strings.ToLower(strings.TrimSpace(provider))
	if clean == "" {
		return errors.New("provider is required")
	}
	reg := s.newGuardrailDriverRegistry()
	if !reg.Has(clean) {
		return fmt.Errorf("unsupported guardrail provider %q (supported: %s)", provider, strings.Join(reg.Providers(), ", "))
	}
	return nil
}

func (s *GatewayServer) handleAdminCreateGuardrailDefinition(w http.ResponseWriter, r *http.Request) {
	orgID := chi.URLParam(r, "orgID")
	op, ok := s.authorizeAdmin(w, r, orgID, true)
	if !ok {
		return
	}
	var req guardrailDefinitionWriteRequest
	if err := decodeAdminJSON(w, r, &req); err != nil {
		httpx.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Message: err.Error()})
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	req.Provider = strings.ToLower(strings.TrimSpace(req.Provider))
	if req.Name == "" {
		httpx.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Message: "name is required"})
		return
	}
	if err := s.validateGuardrailProvider(req.Provider); err != nil {
		httpx.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Message: err.Error()})
		return
	}
	if gwErr := s.validateGuardrailDefinitionConfig(op, req.Config); gwErr != nil {
		httpx.WriteHTTPError(w, gwErr)
		return
	}
	if gwErr := s.validateGuardrailDefinitionSecrets(op, req.Secrets); gwErr != nil {
		httpx.WriteHTTPError(w, gwErr)
		return
	}
	for _, h := range req.EventHooks {
		if !h.IsValid() {
			httpx.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Message: fmt.Sprintf("invalid event_hook %q", h)})
			return
		}
	}
	if len(req.EventHooks) == 0 {
		req.EventHooks = []domain.GuardrailHook{domain.GuardrailHookPreCall}
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}

	defID := "gr_" + uuid.NewString()
	encSecrets, encDEK, err := s.encryptGuardrailSecretsMap(orgID, defID, req.Secrets, false)
	if err != nil {
		writeInternalServerError(w, r, "vault_encryption_error", "Failed to encrypt guardrail secrets", err)
		return
	}

	def := &domain.GuardrailDefinition{
		ID:               defID,
		OrgID:            orgID,
		Name:             req.Name,
		Provider:         req.Provider,
		EventHooks:       req.EventHooks,
		Enabled:          enabled,
		TimeoutMs:        req.TimeoutMs,
		FailOpen:         req.FailOpen,
		Precedence:       req.Precedence,
		Config:           req.Config,
		EncryptedSecrets: encSecrets,
		EncryptedDEK:     encDEK,
	}
	if err := s.repo.CreateGuardrailDefinition(r.Context(), def); err != nil {
		httpx.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Message: err.Error()})
		return
	}
	s.audit(r.Context(), orgID, "guardrail.definition.created", "guardrail_definition", def.ID, map[string]any{
		"name":     def.Name,
		"provider": def.Provider,
		"enabled":  def.Enabled,
	})
	writeJSON(w, http.StatusCreated, toGuardrailDefinitionDTO(def))
}

func (s *GatewayServer) handleAdminListGuardrailDefinitions(w http.ResponseWriter, r *http.Request) {
	orgID := chi.URLParam(r, "orgID")
	if _, ok := s.authorizeAdmin(w, r, orgID, false); !ok {
		return
	}
	onlyEnabled := strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("enabled")), "true")
	defs, err := s.repo.ListGuardrailDefinitions(r.Context(), orgID, onlyEnabled)
	if err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	out := make([]guardrailDefinitionDTO, 0, len(defs))
	for _, d := range defs {
		out = append(out, toGuardrailDefinitionDTO(d))
	}
	page, total, limit, offset, ok := applyListPagination(w, r, out)
	if !ok {
		return
	}
	writePaginatedList(w, page, total, limit, offset)
}

func (s *GatewayServer) handleAdminGetGuardrailDefinition(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "guardrailID")
	def, err := s.repo.GetGuardrailDefinition(r.Context(), id)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			httpx.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusNotFound, Type: domain.ErrorTypeNotFound, Code: "guardrail_not_found", Message: "Guardrail definition not found"})
			return
		}
		writeInternalServerError(w, r, "storage_error", "Failed to load guardrail definition", err)
		return
	}
	if _, ok := s.authorizeAdmin(w, r, def.OrgID, false); !ok {
		return
	}
	writeJSON(w, http.StatusOK, toGuardrailDefinitionDTO(def))
}

func (s *GatewayServer) handleAdminUpdateGuardrailDefinition(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "guardrailID")
	existing, err := s.repo.GetGuardrailDefinition(r.Context(), id)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			httpx.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusNotFound, Type: domain.ErrorTypeNotFound, Code: "guardrail_not_found", Message: "Guardrail definition not found"})
			return
		}
		writeInternalServerError(w, r, "storage_error", "Failed to load guardrail definition", err)
		return
	}
	op, ok := s.authorizeAdmin(w, r, existing.OrgID, true)
	if !ok {
		return
	}
	var req guardrailDefinitionWriteRequest
	if err := decodeAdminJSON(w, r, &req); err != nil {
		httpx.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Message: err.Error()})
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = existing.Name
	}
	provider := strings.ToLower(strings.TrimSpace(req.Provider))
	if provider == "" {
		provider = existing.Provider
	}
	if err := s.validateGuardrailProvider(provider); err != nil {
		httpx.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Message: err.Error()})
		return
	}
	if gwErr := s.validateGuardrailDefinitionConfig(op, req.Config); gwErr != nil {
		httpx.WriteHTTPError(w, gwErr)
		return
	}
	if gwErr := s.validateGuardrailDefinitionSecrets(op, req.Secrets); gwErr != nil {
		httpx.WriteHTTPError(w, gwErr)
		return
	}
	hooks := req.EventHooks
	if len(hooks) == 0 {
		hooks = existing.EventHooks
	}
	for _, h := range hooks {
		if !h.IsValid() {
			httpx.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Message: fmt.Sprintf("invalid event_hook %q", h)})
			return
		}
	}
	enabled := existing.Enabled
	if req.Enabled != nil {
		enabled = *req.Enabled
	}

	encSecrets, encDEK := existing.EncryptedSecrets, existing.EncryptedDEK
	if len(req.Secrets) > 0 {
		encSecrets, encDEK, err = s.encryptGuardrailSecretsMap(existing.OrgID, existing.ID, req.Secrets, false)
		if err != nil {
			writeInternalServerError(w, r, "vault_encryption_error", "Failed to encrypt guardrail secrets", err)
			return
		}
	}

	updated := &domain.GuardrailDefinition{
		ID:               existing.ID,
		OrgID:            existing.OrgID,
		Name:             name,
		Provider:         provider,
		EventHooks:       hooks,
		Enabled:          enabled,
		TimeoutMs:        req.TimeoutMs,
		FailOpen:         req.FailOpen,
		Precedence:       req.Precedence,
		Config:           req.Config,
		EncryptedSecrets: encSecrets,
		EncryptedDEK:     encDEK,
	}
	if err := s.repo.UpdateGuardrailDefinition(r.Context(), updated); err != nil {
		httpx.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Message: err.Error()})
		return
	}
	s.audit(r.Context(), existing.OrgID, "guardrail.definition.updated", "guardrail_definition", updated.ID, map[string]any{
		"name":     updated.Name,
		"provider": updated.Provider,
		"enabled":  updated.Enabled,
	})
	writeJSON(w, http.StatusOK, toGuardrailDefinitionDTO(updated))
}

func (s *GatewayServer) handleAdminDeleteGuardrailDefinition(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "guardrailID")
	existing, err := s.repo.GetGuardrailDefinition(r.Context(), id)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			httpx.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusNotFound, Type: domain.ErrorTypeNotFound, Code: "guardrail_not_found", Message: "Guardrail definition not found"})
			return
		}
		writeInternalServerError(w, r, "storage_error", "Failed to load guardrail definition", err)
		return
	}
	if _, ok := s.authorizeAdmin(w, r, existing.OrgID, true); !ok {
		return
	}
	if err := s.repo.DeleteGuardrailDefinition(r.Context(), id); err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	s.audit(r.Context(), existing.OrgID, "guardrail.definition.deleted", "guardrail_definition", id, map[string]any{
		"name": existing.Name,
	})
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "id": id})
}

// --- Dry-Run Simulator ---

type guardrailSimulateRequest struct {
	Prompt    string                  `json:"prompt,omitempty"`
	Direction string                  `json:"direction,omitempty"` // "input" or "output"
	Policy    *domain.GuardrailPolicy `json:"policy,omitempty"`
}

func (s *GatewayServer) handleAdminSimulateGuardrails(w http.ResponseWriter, r *http.Request) {
	orgID := chi.URLParam(r, "orgID")
	if _, ok := s.authorizeAdmin(w, r, orgID, false); !ok {
		return
	}
	var req guardrailSimulateRequest
	if err := decodeAdminJSON(w, r, &req); err != nil {
		httpx.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Message: err.Error()})
		return
	}

	pol := req.Policy
	if pol == nil {
		loaded, err := s.repo.GetGuardrailPolicy(r.Context(), orgID)
		if err != nil {
			httpx.WriteHTTPError(w, err)
			return
		}
		pol = loaded
	}
	if pol == nil {
		pol = &domain.GuardrailPolicy{OrgID: orgID}
	} else {
		cp := *pol
		cp.OrgID = orgID
		pol = &cp
	}
	if err := validateGuardrailPolicy(pol); err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}

	isOutput := strings.EqualFold(strings.TrimSpace(req.Direction), domain.GuardrailDirectionOutput)
	var outcome *guardrails.CheckOutcome
	var evalErr error
	redactedText := req.Prompt

	simCtx := guardrails.WithUncachedPatternCompilation(r.Context())
	if isOutput {
		probe := &domain.CanonicalChatResponse{
			Choices: []domain.CanonicalChoice{
				{Message: domain.CanonicalMessage{Role: "assistant", Content: req.Prompt}},
			},
		}
		outcome, evalErr = s.guardrails.EvaluateOutputWithPolicy(simCtx, pol, probe)
		if len(probe.Choices) > 0 {
			redactedText = probe.Choices[0].Message.Content
		}
	} else {
		probe := &domain.CanonicalChatRequest{
			Messages: []domain.CanonicalMessage{
				{Role: "user", Content: req.Prompt},
			},
		}
		outcome, evalErr = s.guardrails.EvaluateInputWithPolicy(simCtx, pol, probe)
		if len(probe.Messages) > 0 {
			redactedText = probe.Messages[0].Content
		}
	}

	decision := string(domain.GuardrailDecisionAllow)
	action := ""
	blocked := false
	redacted := false
	var violations []string
	var errMsg string

	if outcome != nil {
		violations = slices.Clone(outcome.Violations)
		redacted = outcome.Redacted
		action = string(outcome.AppliedAction)
		if redacted {
			decision = string(domain.GuardrailDecisionModify)
		} else if len(violations) > 0 {
			decision = string(domain.GuardrailDecisionFlag)
		}
	}
	if evalErr != nil {
		blocked = true
		decision = string(domain.GuardrailDecisionBlock)
		action = string(domain.GuardrailActionBlock)
		errMsg = evalErr.Error()
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"allowed":         !blocked,
		"blocked":         blocked,
		"decision":        decision,
		"action":          action,
		"applied_action":  action,
		"redacted":        redacted,
		"redacted_text":   redactedText,
		"redacted_prompt": redactedText,
		"violations":      violations,
		"error_message":   errMsg,
		"effective_mode":  pol.EffectiveMode(),
	})
}
