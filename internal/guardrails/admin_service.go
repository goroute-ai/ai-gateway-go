package guardrails

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
)

const (
	maxGuardrailConfigDepth = 12
	guardrailRedactedValue  = "[REDACTED]"
	guardrailHeaderKey      = "headers"
	guardrailNotFoundCode   = "guardrail_not_found"
	guardrailNotFoundMsg    = "Guardrail definition not found"
	guardrailStorageErrCode = "storage_error"
	guardrailLoadErrMsg     = "Failed to load guardrail definition"
)

// AdminStore is the narrow storage contract required by AdminService.
type AdminStore interface {
	GetOrganization(ctx context.Context, id string) (*domain.Organization, error)
	CreateOrganization(ctx context.Context, org *domain.Organization) error
	CreateGuardrailDefinition(ctx context.Context, def *domain.GuardrailDefinition) error
	ListGuardrailDefinitions(ctx context.Context, orgID string, enabledOnly bool) ([]*domain.GuardrailDefinition, error)
	GetGuardrailDefinition(ctx context.Context, id string) (*domain.GuardrailDefinition, error)
	UpdateGuardrailDefinition(ctx context.Context, def *domain.GuardrailDefinition) error
	DeleteGuardrailDefinition(ctx context.Context, id string) error
	GetGuardrailPolicy(ctx context.Context, orgID string) (*domain.GuardrailPolicy, error)
}

// AdminAuthorizer checks operator authorization for an organization and returns the resolved OperatorContext.
type AdminAuthorizer func(orgID string, write bool) (*domain.OperatorContext, error)

// AdminServiceDeps groups dependencies for AdminService.
type AdminServiceDeps struct {
	Store               AdminStore
	Engine              *Engine
	IsNotFound          func(err error) bool
	NewDefinitionID     func() string
	HasProvider         func(provider string) (bool, []string)
	EncryptSecrets      func(orgID, defID, plaintext string) (cipher, dek string, err error)
	ResolveEnv          func(string) string
	ValidateOutboundURL func(op *domain.OperatorContext, fieldLabel, rawURL string) *domain.GatewayError
	ValidateHeaders     func(headers map[string]string) *domain.GatewayError
	ValidatePolicy      func(pol *domain.GuardrailPolicy) *domain.GatewayError
	Audit               func(ctx context.Context, orgID, action, resource, resourceID string, details map[string]any)
}

// AdminService orchestrates guardrail definition seeding, CRUD, config/secret validation, and dry-run simulation.
type AdminService struct {
	deps AdminServiceDeps
}

// NewAdminService constructs an AdminService backed by the narrow AdminStore contract.
func NewAdminService(deps AdminServiceDeps) *AdminService {
	return &AdminService{deps: deps}
}

// Store returns the bound AdminStore for lazy wiring checks.
func (s *AdminService) Store() AdminStore {
	if s == nil {
		return nil
	}
	return s.deps.Store
}

// SeedDefinitionInput captures a startup YAML guardrail definition to seed idempotently.
type SeedDefinitionInput struct {
	ID         string
	OrgID      string
	Name       string
	Provider   string
	EventHooks []string
	Enabled    *bool
	TimeoutMs  int
	FailOpen   bool
	Precedence int
	Config     map[string]any
	Secrets    map[string]any
}

// DefinitionDTO is the redacted API representation of a domain.GuardrailDefinition.
type DefinitionDTO struct {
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

// DefinitionWriteInput captures create/update fields for a guardrail definition.
type DefinitionWriteInput struct {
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

// SimulateInput describes a guardrail dry-run simulation request.
type SimulateInput struct {
	Prompt    string                  `json:"prompt,omitempty"`
	Direction string                  `json:"direction,omitempty"`
	Policy    *domain.GuardrailPolicy `json:"policy,omitempty"`
}

// SimulateResult summarizes the dry-run guardrail evaluation result.
type SimulateResult struct {
	Allowed       bool                 `json:"allowed"`
	Blocked       bool                 `json:"blocked"`
	Decision      string               `json:"decision"`
	Action        string               `json:"action"`
	AppliedAction string               `json:"applied_action"`
	Redacted      bool                 `json:"redacted"`
	RedactedText  string               `json:"redacted_text"`
	Violations    []string             `json:"violations"`
	ErrorMessage  string               `json:"error_message"`
	EffectiveMode domain.GuardrailMode `json:"effective_mode"`
}

// ToDefinitionDTO converts a domain.GuardrailDefinition to a redacted DefinitionDTO.
func ToDefinitionDTO(def *domain.GuardrailDefinition) DefinitionDTO {
	return DefinitionDTO{
		ID:         def.ID,
		OrgID:      def.OrgID,
		Name:       def.Name,
		Provider:   def.Provider,
		EventHooks: def.EventHooks,
		Enabled:    def.Enabled,
		TimeoutMs:  def.TimeoutMs,
		FailOpen:   def.FailOpen,
		Precedence: def.Precedence,
		Config:     SanitizeConfigForResponse(def.Config),
		HasSecrets: strings.TrimSpace(def.EncryptedSecrets) != "",
		CreatedAt:  def.CreatedAt,
		UpdatedAt:  def.UpdatedAt,
	}
}

// SanitizeConfigForResponse returns a deep copy of cfg with secret keys and header values redacted.
func SanitizeConfigForResponse(cfg map[string]any) map[string]any {
	if cfg == nil {
		return nil
	}
	res, _ := sanitizeConfigValue(cfg, 0).(map[string]any)
	return res
}

// SeedDefinitions idempotently creates or updates startup YAML guardrail definitions.
func (s *AdminService) SeedDefinitions(ctx context.Context, defaultOrgID string, defs []SeedDefinitionInput) error {
	if s == nil || s.deps.Store == nil || len(defs) == 0 {
		return nil
	}
	defaultOrgID = strings.TrimSpace(defaultOrgID)
	if defaultOrgID == "" {
		defaultOrgID = "org_default"
	}
	for _, defCfg := range defs {
		if err := s.seedSingleDefinition(ctx, defaultOrgID, defCfg); err != nil {
			return err
		}
	}
	return nil
}

func (s *AdminService) seedSingleDefinition(ctx context.Context, defaultOrgID string, defCfg SeedDefinitionInput) error {
	orgID := strings.TrimSpace(defCfg.OrgID)
	if orgID == "" {
		orgID = defaultOrgID
	}
	if err := s.ensureSeedOrganization(ctx, orgID, defaultOrgID); err != nil {
		return fmt.Errorf("ensure org %q for seeded guardrail %q: %w", orgID, defCfg.Name, err)
	}

	defID := strings.TrimSpace(defCfg.ID)
	if defID == "" {
		defID = DeterministicSeedID("gr", orgID, defCfg.Name, defCfg.Provider)
	}
	existingDefs, err := s.deps.Store.ListGuardrailDefinitions(ctx, orgID, false)
	if err != nil {
		return fmt.Errorf("list guardrails for seeding %q: %w", defCfg.Name, err)
	}

	trimmedName := strings.TrimSpace(defCfg.Name)
	trimmedProvider := strings.TrimSpace(defCfg.Provider)
	matched := findMatchingGuardrailDef(existingDefs, defID, trimmedName, trimmedProvider)
	if matched != nil {
		defID = matched.ID
	}

	encSecrets, encDEK, err := s.encryptSecretsMap(orgID, defID, defCfg.Secrets, true)
	if err != nil {
		return fmt.Errorf("encrypt secrets for seeded guardrail %q: %w", defCfg.Name, err)
	}

	def := buildSeededDefinition(orgID, defID, trimmedName, trimmedProvider, defCfg, s.resolveSeededConfig(defCfg.Config), encSecrets, encDEK)
	if matched != nil {
		def.CreatedAt = matched.CreatedAt
		if def.EncryptedSecrets == "" {
			def.EncryptedSecrets = matched.EncryptedSecrets
			def.EncryptedDEK = matched.EncryptedDEK
		}
		if err := s.deps.Store.UpdateGuardrailDefinition(ctx, def); err != nil {
			return fmt.Errorf("update seeded guardrail %q: %w", def.Name, err)
		}
		return nil
	}
	if err := s.deps.Store.CreateGuardrailDefinition(ctx, def); err != nil {
		return fmt.Errorf("create seeded guardrail %q: %w", def.Name, err)
	}
	return nil
}

func (s *AdminService) ensureSeedOrganization(ctx context.Context, orgID, defaultOrgID string) error {
	if _, err := s.deps.Store.GetOrganization(ctx, orgID); err == nil {
		return nil
	}
	name := "Default Organization"
	slug := "default"
	if orgID != defaultOrgID {
		name = orgID
		slug = strings.ToLower(strings.ReplaceAll(orgID, "_", "-"))
	}
	return s.deps.Store.CreateOrganization(ctx, &domain.Organization{
		ID:       orgID,
		Name:     name,
		Slug:     slug,
		IsActive: true,
	})
}

func findMatchingGuardrailDef(defs []*domain.GuardrailDefinition, defID, name, provider string) *domain.GuardrailDefinition {
	for _, ex := range defs {
		if ex.ID == defID || (ex.Name == name && ex.Provider == provider) {
			return ex
		}
	}
	return nil
}

func buildSeededDefinition(
	orgID, defID, name, provider string,
	defCfg SeedDefinitionInput,
	resolvedConfig map[string]any,
	encSecrets, encDEK string,
) *domain.GuardrailDefinition {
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
	now := time.Now().UTC()
	return &domain.GuardrailDefinition{
		ID:               defID,
		OrgID:            orgID,
		Name:             name,
		Provider:         provider,
		EventHooks:       hooks,
		Enabled:          enabled,
		TimeoutMs:        defCfg.TimeoutMs,
		FailOpen:         defCfg.FailOpen,
		Precedence:       defCfg.Precedence,
		Config:           resolvedConfig,
		EncryptedSecrets: encSecrets,
		EncryptedDEK:     encDEK,
		CreatedAt:        now,
		UpdatedAt:        now,
	}
}

// CreateDefinition validates, encrypts secrets for, persists, and audits a new guardrail definition.
func (s *AdminService) CreateDefinition(ctx context.Context, orgID string, req DefinitionWriteInput, authorize AdminAuthorizer) (DefinitionDTO, error) {
	op, err := authorize(orgID, true)
	if err != nil {
		return DefinitionDTO{}, err
	}
	req.Name = strings.TrimSpace(req.Name)
	req.Provider = strings.ToLower(strings.TrimSpace(req.Provider))
	if req.Name == "" {
		return DefinitionDTO{}, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Message: "name is required"}
	}
	if err := s.validateWriteInputs(op, req.Provider, req.Config, req.Secrets, req.EventHooks); err != nil {
		return DefinitionDTO{}, err
	}

	hooks := req.EventHooks
	if len(hooks) == 0 {
		hooks = []domain.GuardrailHook{domain.GuardrailHookPreCall}
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}

	defID := s.nextDefinitionID()
	encSecrets, encDEK, err := s.encryptSecretsMap(orgID, defID, req.Secrets, false)
	if err != nil {
		return DefinitionDTO{}, &domain.GatewayError{
			StatusCode: http.StatusInternalServerError,
			Type:       domain.ErrorTypeServer,
			Code:       "vault_encryption_error",
			Message:    "Failed to encrypt guardrail secrets",
		}
	}

	def := &domain.GuardrailDefinition{
		ID:               defID,
		OrgID:            orgID,
		Name:             req.Name,
		Provider:         req.Provider,
		EventHooks:       hooks,
		Enabled:          enabled,
		TimeoutMs:        req.TimeoutMs,
		FailOpen:         req.FailOpen,
		Precedence:       req.Precedence,
		Config:           req.Config,
		EncryptedSecrets: encSecrets,
		EncryptedDEK:     encDEK,
	}
	if err := s.deps.Store.CreateGuardrailDefinition(ctx, def); err != nil {
		return DefinitionDTO{}, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Message: err.Error()}
	}
	s.recordAudit(ctx, orgID, "guardrail.definition.created", "guardrail_definition", def.ID, map[string]any{
		"name":     def.Name,
		"provider": def.Provider,
		"enabled":  def.Enabled,
	})
	return ToDefinitionDTO(def), nil
}

// ListDefinitions lists sanitized guardrail definitions for an authorized organization.
func (s *AdminService) ListDefinitions(ctx context.Context, orgID string, onlyEnabled bool, authorize AdminAuthorizer) ([]DefinitionDTO, error) {
	if _, err := authorize(orgID, false); err != nil {
		return nil, err
	}
	defs, err := s.deps.Store.ListGuardrailDefinitions(ctx, orgID, onlyEnabled)
	if err != nil {
		return nil, err
	}
	out := make([]DefinitionDTO, 0, len(defs))
	for _, d := range defs {
		out = append(out, ToDefinitionDTO(d))
	}
	return out, nil
}

// GetDefinition fetches a single sanitized guardrail definition after verifying read authorization.
func (s *AdminService) GetDefinition(ctx context.Context, id string, authorize AdminAuthorizer) (DefinitionDTO, error) {
	def, err := s.loadDefinition(ctx, id)
	if err != nil {
		return DefinitionDTO{}, err
	}
	if _, err := authorize(def.OrgID, false); err != nil {
		return DefinitionDTO{}, err
	}
	return ToDefinitionDTO(def), nil
}

// UpdateDefinition validates and updates an existing guardrail definition.
func (s *AdminService) UpdateDefinition(ctx context.Context, id string, req DefinitionWriteInput, authorize AdminAuthorizer) (DefinitionDTO, error) {
	existing, err := s.loadDefinition(ctx, id)
	if err != nil {
		return DefinitionDTO{}, err
	}
	op, err := authorize(existing.OrgID, true)
	if err != nil {
		return DefinitionDTO{}, err
	}

	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = existing.Name
	}
	provider := strings.ToLower(strings.TrimSpace(req.Provider))
	if provider == "" {
		provider = existing.Provider
	}
	hooks := req.EventHooks
	if len(hooks) == 0 {
		hooks = existing.EventHooks
	}
	if err := s.validateWriteInputs(op, provider, req.Config, req.Secrets, hooks); err != nil {
		return DefinitionDTO{}, err
	}

	enabled := existing.Enabled
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	encSecrets, encDEK := existing.EncryptedSecrets, existing.EncryptedDEK
	if len(req.Secrets) > 0 {
		encSecrets, encDEK, err = s.encryptSecretsMap(existing.OrgID, existing.ID, req.Secrets, false)
		if err != nil {
			return DefinitionDTO{}, &domain.GatewayError{
				StatusCode: http.StatusInternalServerError,
				Type:       domain.ErrorTypeServer,
				Code:       "vault_encryption_error",
				Message:    "Failed to encrypt guardrail secrets",
			}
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
	if err := s.deps.Store.UpdateGuardrailDefinition(ctx, updated); err != nil {
		return DefinitionDTO{}, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Message: err.Error()}
	}
	s.recordAudit(ctx, existing.OrgID, "guardrail.definition.updated", "guardrail_definition", updated.ID, map[string]any{
		"name":     updated.Name,
		"provider": updated.Provider,
		"enabled":  updated.Enabled,
	})
	return ToDefinitionDTO(updated), nil
}

// DeleteDefinition removes a guardrail definition after verifying write authorization.
func (s *AdminService) DeleteDefinition(ctx context.Context, id string, authorize AdminAuthorizer) error {
	existing, err := s.loadDefinition(ctx, id)
	if err != nil {
		return err
	}
	if _, err := authorize(existing.OrgID, true); err != nil {
		return err
	}
	if err := s.deps.Store.DeleteGuardrailDefinition(ctx, id); err != nil {
		return err
	}
	s.recordAudit(ctx, existing.OrgID, "guardrail.definition.deleted", "guardrail_definition", id, map[string]any{
		"name": existing.Name,
	})
	return nil
}

// Simulate runs a non-persisted dry-run guardrail evaluation for input or output text.
func (s *AdminService) Simulate(ctx context.Context, orgID string, req SimulateInput, authorize AdminAuthorizer) (*SimulateResult, error) {
	if _, err := authorize(orgID, false); err != nil {
		return nil, err
	}
	pol, err := s.resolveSimulationPolicy(ctx, orgID, req.Policy)
	if err != nil {
		return nil, err
	}

	isOutput := strings.EqualFold(strings.TrimSpace(req.Direction), domain.GuardrailDirectionOutput)
	simCtx := WithUncachedPatternCompilation(ctx)
	outcome, redactedText, evalErr := s.runSimulationEval(simCtx, pol, req.Prompt, isOutput)

	res := &SimulateResult{
		Decision:      string(domain.GuardrailDecisionAllow),
		RedactedText:  redactedText,
		EffectiveMode: pol.EffectiveMode(),
	}
	if outcome != nil {
		res.Violations = slices.Clone(outcome.Violations)
		res.Redacted = outcome.Redacted
		res.Action = string(outcome.AppliedAction)
		res.AppliedAction = res.Action
		if res.Redacted {
			res.Decision = string(domain.GuardrailDecisionModify)
		} else if len(res.Violations) > 0 {
			res.Decision = string(domain.GuardrailDecisionFlag)
		}
	}
	if evalErr != nil {
		res.Blocked = true
		res.Decision = string(domain.GuardrailDecisionBlock)
		res.Action = string(domain.GuardrailActionBlock)
		res.AppliedAction = res.Action
		res.ErrorMessage = evalErr.Error()
	}
	res.Allowed = !res.Blocked
	return res, nil
}

func (s *AdminService) resolveSimulationPolicy(ctx context.Context, orgID string, override *domain.GuardrailPolicy) (*domain.GuardrailPolicy, error) {
	pol := override
	if pol == nil {
		loaded, err := s.deps.Store.GetGuardrailPolicy(ctx, orgID)
		if err != nil {
			return nil, err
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
	if s.deps.ValidatePolicy != nil {
		if gwErr := s.deps.ValidatePolicy(pol); gwErr != nil {
			return nil, gwErr
		}
	}
	return pol, nil
}

func (s *AdminService) runSimulationEval(ctx context.Context, pol *domain.GuardrailPolicy, prompt string, isOutput bool) (*CheckOutcome, string, error) {
	redactedText := prompt
	if isOutput {
		probe := &domain.CanonicalChatResponse{
			Choices: []domain.CanonicalChoice{
				{Message: domain.CanonicalMessage{Role: "assistant", Content: prompt}},
			},
		}
		outcome, evalErr := s.deps.Engine.EvaluateOutputWithPolicy(ctx, pol, probe)
		if len(probe.Choices) > 0 {
			redactedText = probe.Choices[0].Message.Content
		}
		return outcome, redactedText, evalErr
	}
	probe := &domain.CanonicalChatRequest{
		Messages: []domain.CanonicalMessage{
			{Role: "user", Content: prompt},
		},
	}
	outcome, evalErr := s.deps.Engine.EvaluateInputWithPolicy(ctx, pol, probe)
	if len(probe.Messages) > 0 {
		redactedText = probe.Messages[0].Content
	}
	return outcome, redactedText, evalErr
}

func (s *AdminService) loadDefinition(ctx context.Context, id string) (*domain.GuardrailDefinition, error) {
	def, err := s.deps.Store.GetGuardrailDefinition(ctx, id)
	if err != nil {
		if s.deps.IsNotFound != nil && s.deps.IsNotFound(err) {
			return nil, &domain.GatewayError{StatusCode: http.StatusNotFound, Type: domain.ErrorTypeNotFound, Code: guardrailNotFoundCode, Message: guardrailNotFoundMsg}
		}
		return nil, &domain.GatewayError{StatusCode: http.StatusInternalServerError, Type: domain.ErrorTypeServer, Code: guardrailStorageErrCode, Message: guardrailLoadErrMsg}
	}
	return def, nil
}

func (s *AdminService) validateWriteInputs(op *domain.OperatorContext, provider string, cfg, secrets map[string]any, hooks []domain.GuardrailHook) error {
	if err := s.validateProvider(provider); err != nil {
		return &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Message: err.Error()}
	}
	if gwErr := s.ValidateDefinitionConfig(op, cfg); gwErr != nil {
		return gwErr
	}
	if gwErr := s.ValidateDefinitionSecrets(op, secrets); gwErr != nil {
		return gwErr
	}
	for _, h := range hooks {
		if !h.IsValid() {
			return &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Message: fmt.Sprintf("invalid event_hook %q", h)}
		}
	}
	return nil
}

func (s *AdminService) validateProvider(provider string) error {
	clean := strings.ToLower(strings.TrimSpace(provider))
	if clean == "" {
		return errors.New("provider is required")
	}
	if s.deps.HasProvider == nil {
		return nil
	}
	if ok, supported := s.deps.HasProvider(clean); !ok {
		return fmt.Errorf("unsupported guardrail provider %q (supported: %s)", provider, strings.Join(supported, ", "))
	}
	return nil
}

// ValidateDefinitionConfig validates guardrail config maps for forbidden plaintext secrets, headers, and outbound URLs.
func (s *AdminService) ValidateDefinitionConfig(op *domain.OperatorContext, cfg map[string]any) *domain.GatewayError {
	return s.validateDefinitionConfigDepth(op, cfg, 0)
}

func validateNestedMapValue(
	v any,
	depth int,
	errCode, errMsg string,
	visitMap func(m map[string]any, depth int) *domain.GatewayError,
) *domain.GatewayError {
	if depth > maxGuardrailConfigDepth {
		return &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       errCode,
			Message:    errMsg,
		}
	}
	switch nested := v.(type) {
	case map[string]any:
		return visitMap(nested, depth)
	case map[string]string:
		converted := make(map[string]any, len(nested))
		for k, sv := range nested {
			converted[k] = sv
		}
		return visitMap(converted, depth)
	case []any:
		for _, elem := range nested {
			if gwErr := validateNestedMapValue(elem, depth+1, errCode, errMsg, visitMap); gwErr != nil {
				return gwErr
			}
		}
	}
	return nil
}

func (s *AdminService) validateDefinitionConfigDepth(op *domain.OperatorContext, cfg map[string]any, depth int) *domain.GatewayError {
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
		if gwErr := s.validateConfigEntry(op, k, v, depth); gwErr != nil {
			return gwErr
		}
	}
	return nil
}

func (s *AdminService) validateConfigEntry(op *domain.OperatorContext, k string, v any, depth int) *domain.GatewayError {
	lower := strings.ToLower(strings.TrimSpace(k))
	if isGuardrailSecretKey(lower) {
		return &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "secret_in_config_forbidden",
			Message:    fmt.Sprintf("guardrail config key %q contains a secret and must be stored in the encrypted secrets field instead", k),
		}
	}
	if lower == guardrailHeaderKey {
		return s.validateConfigHeadersValue(v)
	}
	if isGuardrailURLKey(lower) {
		if rawURL, ok := v.(string); ok && s.deps.ValidateOutboundURL != nil {
			return s.deps.ValidateOutboundURL(op, fmt.Sprintf("config %q", k), rawURL)
		}
		return nil
	}
	return validateNestedMapValue(
		v,
		depth+1,
		"invalid_guardrail_config",
		"guardrail config nesting exceeds maximum allowed depth",
		func(m map[string]any, d int) *domain.GatewayError {
			return s.validateDefinitionConfigDepth(op, m, d)
		},
	)
}

func (s *AdminService) validateConfigHeadersValue(v any) *domain.GatewayError {
	hdrs := make(map[string]string)
	switch hm := v.(type) {
	case map[string]any:
		for hk, hv := range hm {
			if isGuardrailSecretKey(strings.ToLower(strings.TrimSpace(hk))) {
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
			if isGuardrailSecretKey(strings.ToLower(strings.TrimSpace(hk))) {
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
	if s.deps.ValidateHeaders != nil {
		return s.deps.ValidateHeaders(hdrs)
	}
	return nil
}

// ValidateDefinitionSecrets validates guardrail secrets maps for nesting depth and outbound URL policy compliance.
func (s *AdminService) ValidateDefinitionSecrets(op *domain.OperatorContext, secrets map[string]any) *domain.GatewayError {
	return s.validateDefinitionSecretsDepth(op, secrets, 0)
}

func (s *AdminService) validateDefinitionSecretsDepth(op *domain.OperatorContext, secrets map[string]any, depth int) *domain.GatewayError {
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
			if rawURL, ok := v.(string); ok && s.deps.ValidateOutboundURL != nil {
				if gwErr := s.deps.ValidateOutboundURL(op, fmt.Sprintf("secrets %q", k), rawURL); gwErr != nil {
					return gwErr
				}
			}
			continue
		}
		if gwErr := validateNestedMapValue(
			v,
			depth+1,
			"invalid_guardrail_secrets",
			"guardrail secrets nesting exceeds maximum allowed depth",
			func(m map[string]any, d int) *domain.GatewayError {
				return s.validateDefinitionSecretsDepth(op, m, d)
			},
		); gwErr != nil {
			return gwErr
		}
	}
	return nil
}

// DeterministicSeedID returns a deterministic prefix-qualified ID derived from parts.
func DeterministicSeedID(prefix string, parts ...string) string {
	h := sha256.New()
	for _, p := range parts {
		_, _ = h.Write([]byte(p))
		_, _ = h.Write([]byte{0})
	}
	return prefix + "_" + hex.EncodeToString(h.Sum(nil))[:16]
}

func (s *AdminService) resolveEnvAnyValue(v any) any {
	if s.deps.ResolveEnv == nil {
		return v
	}
	switch tv := v.(type) {
	case string:
		return s.deps.ResolveEnv(tv)
	case map[string]string:
		out := make(map[string]string, len(tv))
		for k, sv := range tv {
			out[k] = s.deps.ResolveEnv(sv)
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(tv))
		for k, mv := range tv {
			out[k] = s.resolveEnvAnyValue(mv)
		}
		return out
	default:
		return v
	}
}

func (s *AdminService) resolveSeededConfig(src map[string]any) map[string]any {
	if src == nil {
		return nil
	}
	out := make(map[string]any, len(src))
	for k, v := range src {
		lower := strings.ToLower(strings.TrimSpace(k))
		if lower == guardrailHeaderKey || isGuardrailSecretKey(lower) {
			out[k] = s.resolveEnvAnyValue(v)
			continue
		}
		out[k] = v
	}
	return out
}

func (s *AdminService) encryptSecretsMap(orgID, defID string, secrets map[string]any, resolveEnv bool) (string, string, error) {
	if len(secrets) == 0 {
		return "", "", nil
	}
	if s.deps.EncryptSecrets == nil {
		return "", "", errors.New("vault is not configured to encrypt guardrail secrets")
	}
	resolved := make(map[string]any, len(secrets))
	for k, v := range secrets {
		if resolveEnv {
			resolved[k] = s.resolveEnvAnyValue(v)
			continue
		}
		resolved[k] = v
	}
	rawJSON, err := json.Marshal(resolved)
	if err != nil {
		return "", "", err
	}
	return s.deps.EncryptSecrets(orgID, defID, string(rawJSON))
}

func (s *AdminService) nextDefinitionID() string {
	if s.deps.NewDefinitionID != nil {
		return s.deps.NewDefinitionID()
	}
	return DeterministicSeedID("gr", strconv.FormatInt(time.Now().UTC().UnixNano(), 10))
}

func (s *AdminService) recordAudit(ctx context.Context, orgID, action, resource, resourceID string, details map[string]any) {
	if s.deps.Audit != nil {
		s.deps.Audit(ctx, orgID, action, resource, resourceID, details)
	}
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

func sanitizeConfigValue(v any, depth int) any {
	if depth > maxGuardrailConfigDepth {
		return guardrailRedactedValue
	}
	switch val := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(val))
		for k, elem := range val {
			lower := strings.ToLower(strings.TrimSpace(k))
			if isGuardrailSecretKey(lower) {
				out[k] = guardrailRedactedValue
				continue
			}
			if lower == guardrailHeaderKey {
				out[k] = redactGuardrailHeadersValue(elem)
				continue
			}
			out[k] = sanitizeConfigValue(elem, depth+1)
		}
		return out
	case map[string]string:
		out := make(map[string]string, len(val))
		for k, elem := range val {
			if isGuardrailSecretKey(strings.ToLower(strings.TrimSpace(k))) {
				out[k] = guardrailRedactedValue
				continue
			}
			out[k] = elem
		}
		return out
	case []any:
		out := make([]any, len(val))
		for i, elem := range val {
			out[i] = sanitizeConfigValue(elem, depth+1)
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
			redacted[hk] = guardrailRedactedValue
		}
		return redacted
	case map[string]string:
		redacted := make(map[string]string, len(hm))
		for hk := range hm {
			redacted[hk] = guardrailRedactedValue
		}
		return redacted
	default:
		return guardrailRedactedValue
	}
}
