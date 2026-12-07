package validation

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
)

const maxFallbackLookupDepth = 16

var validRoles = []string{"system", "developer", "user", "assistant", "tool"}

// Store is the narrow storage contract required by Validator.
type Store interface {
	GetModelGroupByID(ctx context.Context, id string) (*domain.ModelGroup, error)
	GetModelGroupByAlias(ctx context.Context, orgID, alias string) (*domain.ModelGroup, error)
	ListDeploymentsByGroup(ctx context.Context, groupID string) ([]*domain.Deployment, error)
	GetGlobalModel(ctx context.Context, id string) (*domain.GlobalModel, error)
}

// Validator enforces schema, parameter bounds, model capabilities, and context-window limits
// prior to routing and load balancing.
type Validator struct {
	repo                        Store
	allowDefaultFallbacks       atomic.Bool
	dropUnsupportedParams       atomic.Bool
	fallbackOnUnsupportedParams atomic.Bool
}

// NewValidator creates a pre-routing Validator backed by repo for model capability and limit lookups.
func NewValidator(repo Store) *Validator {
	return &Validator{repo: repo}
}

// SetAllowDefaultFallbacks configures whether pre-flight context-window validation
// permits oversized prompts when router-level default fallbacks are configured.
func (v *Validator) SetAllowDefaultFallbacks(allow bool) {
	if v == nil {
		return
	}
	v.allowDefaultFallbacks.Store(allow)
}

// SetDropUnsupportedParams configures whether pre-flight parameter validation
// permits droppable capabilities/parameters to pass through for runtime sanitization.
func (v *Validator) SetDropUnsupportedParams(allow bool) {
	if v == nil {
		return
	}
	v.dropUnsupportedParams.Store(allow)
}

// SetFallbackOnUnsupportedParams configures whether pre-flight capability checks allow
// requests with configured fallback groups to attempt fallback routing instead of failing 400.
func (v *Validator) SetFallbackOnUnsupportedParams(allow bool) {
	if v == nil {
		return
	}
	v.fallbackOnUnsupportedParams.Store(allow)
}

// ValidateChatRequest validates request parameters, capabilities, and context-window constraints.
func (v *Validator) ValidateChatRequest(ctx context.Context, orgID string, req *domain.CanonicalChatRequest, estimatedPromptTokens int) error {
	if req == nil {
		return &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "empty_request",
			Message:    "ChatCompletion request cannot be nil",
		}
	}
	hasImageInput, err := validateChatMessages(req.Messages)
	if err != nil {
		return err
	}
	if err := validateSamplingAndResponseFormat(req); err != nil {
		return err
	}

	// If the requested model is not a smart alias, resolve the target group deployments / GlobalModel to verify capabilities & context limits.
	requested := strings.TrimSpace(req.Model)
	if requested != "" && !domain.IsSmartAlias(requested) && v.repo != nil {
		if err := v.validateTargetModelCapabilities(ctx, orgID, requested, req, hasImageInput, estimatedPromptTokens); err != nil {
			return err
		}
	}

	return validateDocumentParts(req.Messages)
}

func validateChatMessages(messages []domain.CanonicalMessage) (bool, error) {
	if len(messages) == 0 {
		return false, &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "missing_messages",
			Message:    "messages array cannot be empty",
		}
	}
	hasImageInput := false
	for i, m := range messages {
		role := strings.ToLower(strings.TrimSpace(m.Role))
		if !slices.Contains(validRoles, role) {
			return false, &domain.GatewayError{
				StatusCode: http.StatusBadRequest,
				Type:       domain.ErrorTypeInvalidRequest,
				Code:       "invalid_message_role",
				Message:    fmt.Sprintf("messages[%d].role %q is invalid (allowed: system, developer, user, assistant, tool)", i, m.Role),
			}
		}
		for _, p := range m.Parts {
			if p.Type == "image_url" && p.ImageURL != nil && p.ImageURL.URL != "" {
				hasImageInput = true
			}
		}
	}
	return hasImageInput, nil
}

func validateSamplingAndResponseFormat(req *domain.CanonicalChatRequest) error {
	if req.Temperature != nil && (*req.Temperature < 0.0 || *req.Temperature > 2.0) {
		return &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "invalid_temperature",
			Message:    fmt.Sprintf("temperature %.2f must be between 0.0 and 2.0", *req.Temperature),
		}
	}
	if req.TopP != nil && (*req.TopP < 0.0 || *req.TopP > 1.0) {
		return &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "invalid_top_p",
			Message:    fmt.Sprintf("top_p %.2f must be between 0.0 and 1.0", *req.TopP),
		}
	}
	if req.MaxTokens != nil && *req.MaxTokens <= 0 {
		return &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "invalid_max_tokens",
			Message:    "max_tokens must be greater than 0",
		}
	}
	return validateResponseFormat(req.ResponseFormat)
}

func validateResponseFormat(rf *domain.ResponseFormat) error {
	if rf == nil {
		return nil
	}
	switch strings.ToLower(strings.TrimSpace(rf.Type)) {
	case "", "text", "json_object":
		return nil
	case "json_schema":
		if len(rf.JSONSchema) == 0 {
			return &domain.GatewayError{
				StatusCode: http.StatusBadRequest,
				Type:       domain.ErrorTypeInvalidRequest,
				Code:       "invalid_response_format",
				Message:    `response_format.json_schema is required when response_format.type is "json_schema"`,
			}
		}
		return nil
	default:
		return &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "invalid_response_format",
			Message:    fmt.Sprintf("response_format.type %q is invalid (allowed: text, json_object, json_schema)", rf.Type),
		}
	}
}

func validateDocumentParts(messages []domain.CanonicalMessage) error {
	for _, m := range messages {
		for _, p := range m.Parts {
			if p.Type != "document" || p.Document == nil {
				continue
			}
			switch strings.ToLower(strings.TrimSpace(p.Document.MimeType)) {
			case "application/pdf", "text/plain", "text/csv", "text/markdown", "text/html":
			default:
				return &domain.GatewayError{
					StatusCode: http.StatusBadRequest,
					Type:       domain.ErrorTypeInvalidRequest,
					Code:       "unsupported_document_mime_type",
					Message:    fmt.Sprintf("Document MIME type %q is not supported", p.Document.MimeType),
				}
			}
			if p.Document.Data != "" && base64.StdEncoding.DecodedLen(len(p.Document.Data)) > 25*1024*1024 {
				return &domain.GatewayError{
					StatusCode: http.StatusRequestEntityTooLarge,
					Type:       domain.ErrorTypeInvalidRequest,
					Code:       "document_too_large",
					Message:    "Document payload exceeds 25 MiB limit",
				}
			}
		}
	}
	return nil
}

const errCodeCapabilityNotSupported = "capability_not_supported"

func (v *Validator) validateTargetModelCapabilities(
	ctx context.Context,
	orgID string,
	requested string,
	req *domain.CanonicalChatRequest,
	hasImageInput bool,
	estimatedPromptTokens int,
) error {
	mg, deps, gm := v.resolveTargetContext(ctx, orgID, requested)
	models := collectActiveGlobalModels(deps, gm)
	if len(models) == 0 {
		return nil
	}
	effectiveDrop := (mg != nil && mg.DropUnsupportedParams) || v.dropUnsupportedParams.Load()
	if req.GoRouteExtensions != nil && req.GoRouteExtensions.DropUnsupportedParams != nil {
		effectiveDrop = *req.GoRouteExtensions.DropUnsupportedParams
	}
	canFallbackCaps := v.fallbackOnUnsupportedParams.Load() && (v.allowDefaultFallbacks.Load() || hasGroupFallbackRefs(mg))

	if err := checkRequiredModelCapabilities(models, req, hasImageInput, effectiveDrop, canFallbackCaps); err != nil {
		return err
	}
	return v.checkModelTokenLimits(ctx, mg, deps, models, req, estimatedPromptTokens, effectiveDrop)
}

func collectActiveGlobalModels(deps []*domain.Deployment, gm *domain.GlobalModel) []*domain.GlobalModel {
	var models []*domain.GlobalModel
	for _, d := range deps {
		if d != nil && d.GlobalModel != nil && d.Status != domain.DeploymentStatusDisabled {
			models = append(models, d.GlobalModel)
		}
	}
	if len(models) == 0 && gm != nil {
		models = []*domain.GlobalModel{gm}
	}
	return models
}

func checkRequiredModelCapabilities(
	models []*domain.GlobalModel,
	req *domain.CanonicalChatRequest,
	hasImageInput bool,
	effectiveDrop bool,
	canFallbackCaps bool,
) error {
	if canFallbackCaps {
		return nil
	}
	primaryName := models[0].ModelName
	checks := []struct {
		needed  bool
		support func(*domain.GlobalModel) bool
		msg     string
	}{
		{
			needed: req.Stream,
			support: func(m *domain.GlobalModel) bool {
				return m.ResolveCapabilities().Streaming != domain.CapabilityUnsupported
			},
			msg: fmt.Sprintf("Model %q does not support SSE streaming (stream: true)", primaryName),
		},
		{
			needed:  len(req.Tools) > 0 && !effectiveDrop,
			support: func(m *domain.GlobalModel) bool { return m.ResolveCapabilities().Tools != domain.CapabilityUnsupported },
			msg:     fmt.Sprintf("Model %q does not support function/tool calling", primaryName),
		},
		{
			needed: hasImageInput,
			support: func(m *domain.GlobalModel) bool {
				return m.ResolveCapabilities().Vision != domain.CapabilityUnsupported
			},
			msg: fmt.Sprintf("Model %q does not support multimodal vision inputs", primaryName),
		},
		{
			needed: req.ResponseFormat != nil && req.ResponseFormat.Type == "json_schema" && !effectiveDrop,
			support: func(m *domain.GlobalModel) bool {
				return m.ResolveCapabilities().StructuredOutputs != domain.CapabilityUnsupported
			},
			msg: fmt.Sprintf("Model %q does not support structured outputs (json_schema)", primaryName),
		},
		{
			needed: domain.HasActiveReasoningEffort(req.ReasoningEffort) && !effectiveDrop,
			support: func(m *domain.GlobalModel) bool {
				return m.ResolveCapabilities().Reasoning != domain.CapabilityUnsupported
			},
			msg: fmt.Sprintf("Model %q does not support reasoning_effort", primaryName),
		},
	}
	for _, c := range checks {
		if c.needed && !slices.ContainsFunc(models, c.support) {
			return &domain.GatewayError{
				StatusCode: http.StatusBadRequest,
				Type:       domain.ErrorTypeInvalidRequest,
				Code:       errCodeCapabilityNotSupported,
				Message:    c.msg,
			}
		}
	}
	return nil
}

func (v *Validator) checkModelTokenLimits(
	ctx context.Context,
	mg *domain.ModelGroup,
	deps []*domain.Deployment,
	models []*domain.GlobalModel,
	req *domain.CanonicalChatRequest,
	estimatedPromptTokens int,
	effectiveDrop bool,
) error {
	primaryName := models[0].ModelName
	maxSeenInput := 0
	fitsAnyInput := false
	for _, m := range models {
		if m.MaxInputTokens <= 0 || estimatedPromptTokens <= m.MaxInputTokens {
			fitsAnyInput = true
			break
		}
		if m.MaxInputTokens > maxSeenInput {
			maxSeenInput = m.MaxInputTokens
		}
	}
	if !fitsAnyInput && maxSeenInput > 0 && !v.canRouteLargerContext(ctx, mg, deps, estimatedPromptTokens) {
		return &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "context_length_exceeded",
			Message:    fmt.Sprintf("Estimated prompt tokens (%d) exceed model %q maximum context window (%d tokens)", estimatedPromptTokens, primaryName, maxSeenInput),
		}
	}
	if req.MaxTokens != nil && !effectiveDrop && !slices.ContainsFunc(models, func(m *domain.GlobalModel) bool {
		return m.MaxOutputTokens <= 0 || *req.MaxTokens <= m.MaxOutputTokens
	}) {
		maxOut := models[0].MaxOutputTokens
		return &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "max_output_tokens_exceeded",
			Message:    fmt.Sprintf("Requested max_tokens (%d) exceeds model %q maximum output tokens (%d)", *req.MaxTokens, primaryName, maxOut),
		}
	}
	return nil
}

func (v *Validator) resolveTargetContext(ctx context.Context, orgID, modelOrAlias string) (*domain.ModelGroup, []*domain.Deployment, *domain.GlobalModel) {
	if mg, err := v.repo.GetModelGroupByAlias(ctx, orgID, modelOrAlias); err == nil && mg != nil {
		deps, err := v.repo.ListDeploymentsByGroup(ctx, mg.ID)
		if err == nil {
			var fallbackGM *domain.GlobalModel
			for _, d := range deps {
				if d == nil || d.GlobalModel == nil {
					continue
				}
				if d.Status != domain.DeploymentStatusDisabled {
					return mg, deps, d.GlobalModel
				}
				if fallbackGM == nil {
					fallbackGM = d.GlobalModel
				}
			}
			if fallbackGM != nil {
				return mg, deps, fallbackGM
			}
		}
		if gm, err := v.repo.GetGlobalModel(ctx, modelOrAlias); err == nil {
			return mg, deps, gm
		}
		return mg, deps, nil
	}
	if gm, err := v.repo.GetGlobalModel(ctx, modelOrAlias); err == nil {
		return nil, nil, gm
	}
	return nil, nil, nil
}

func hasGroupFallbackRefs(mg *domain.ModelGroup) bool {
	if mg == nil {
		return false
	}
	return len(mg.FallbackTargets) > 0 ||
		len(mg.FallbackGroupIDs) > 0 ||
		len(mg.ContextWindowFallbacks) > 0 ||
		len(mg.ContentPolicyFallbacks) > 0 ||
		len(mg.SaturationFallbacks) > 0
}

func (v *Validator) canRouteLargerContext(ctx context.Context, mg *domain.ModelGroup, deps []*domain.Deployment, estimatedPromptTokens int) bool {
	if v.allowDefaultFallbacks.Load() {
		return true
	}
	if mg == nil {
		return false
	}
	if len(mg.ContextWindowFallbacks) > 0 {
		return true
	}
	if anyDeploymentFits(deps, estimatedPromptTokens) {
		return true
	}
	return v.hasFittingFallbackGroup(ctx, mg, estimatedPromptTokens)
}

func anyDeploymentFits(deps []*domain.Deployment, estimatedPromptTokens int) bool {
	for _, d := range deps {
		if d == nil || d.GlobalModel == nil || d.Status == domain.DeploymentStatusDisabled {
			continue
		}
		if d.GlobalModel.MaxInputTokens >= estimatedPromptTokens {
			return true
		}
	}
	return false
}

func (v *Validator) hasFittingFallbackGroup(ctx context.Context, root *domain.ModelGroup, estimatedPromptTokens int) bool {
	if root == nil || v.repo == nil {
		return false
	}
	visited := map[string]struct{}{}
	if root.ID != "" {
		visited[root.ID] = struct{}{}
	}
	var walk func(current *domain.ModelGroup, depth int) bool
	walk = func(current *domain.ModelGroup, depth int) bool {
		if current == nil || depth >= maxFallbackLookupDepth {
			return false
		}
		refs := make([]string, 0, len(current.FallbackTargets)+len(current.FallbackGroupIDs))
		for _, t := range current.FallbackTargets {
			refs = append(refs, t.GroupAliasOrID)
		}
		refs = append(refs, current.FallbackGroupIDs...)
		for _, rawRef := range refs {
			ref := strings.TrimSpace(rawRef)
			if ref == "" {
				continue
			}
			fbGroup, err := v.repo.GetModelGroupByID(ctx, ref)
			if err != nil || fbGroup == nil {
				fbGroup, err = v.repo.GetModelGroupByAlias(ctx, root.OrgID, ref)
			}
			if err != nil || fbGroup == nil || !fbGroup.IsActive || fbGroup.OrgID != root.OrgID {
				continue
			}
			if _, seen := visited[fbGroup.ID]; seen {
				continue
			}
			visited[fbGroup.ID] = struct{}{}
			if len(fbGroup.ContextWindowFallbacks) > 0 {
				return true
			}
			if deps, err := v.repo.ListDeploymentsByGroup(ctx, fbGroup.ID); err == nil && anyDeploymentFits(deps, estimatedPromptTokens) {
				return true
			}
			if walk(fbGroup, depth+1) {
				return true
			}
		}
		return false
	}
	return walk(root, 0)
}
