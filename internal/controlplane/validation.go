package controlplane

import (
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/goroute-ai/ai-gateway-go/internal/adapter"
	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/guardrails"
	"github.com/goroute-ai/ai-gateway-go/internal/security/network"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

const (
	errCodeInvalidSoftBudget     = "invalid_soft_budget"
	errMsgSoftBudgetNegative     = "soft_budget_micros cannot be negative"
	errCodePlatformAdminRequired = "platform_admin_required"
	errCodeInsufficientPerms     = "insufficient_permissions"
	errCodeCrossOrgAccessDenied  = "cross_org_access_denied"
	errCodeDeploymentNotFound    = "deployment_not_found"
	errMsgDeploymentNotFound     = "Deployment not found"
	errCodeModelGroupNotFound    = "model_group_not_found"
	errMsgModelGroupNotFound     = "Model group not found"
	fieldGlobalModel             = "global_model"
	fieldProvider                = "provider"
	fieldName                    = "name"
	fieldIsActive                = "is_active"
	fieldTeamID                  = "team_id"
	fieldUserID                  = "user_id"
	errMsgOrgIDRequired          = "org_id is required"
	errCodeVirtualKeyNotFound    = "virtual_key_not_found"
	errCodeGovernanceUnsupported = "governance_unsupported"
	errCodeCrossTeamAccessDenied = "cross_team_access_denied"
)

// IsPrivilegedOrgOrPlatformRole reports whether role grants organization-wide or platform privileges.
func IsPrivilegedOrgOrPlatformRole(role domain.Role) bool {
	switch role {
	case domain.RolePlatformAdmin, domain.RoleOrgAdmin, domain.RoleOrgViewer, domain.RoleViewer:
		return true
	default:
		return false
	}
}

// ValidateOperatorCanMutateTargetRole checks whether op may mutate a resource carrying targetRole.
func ValidateOperatorCanMutateTargetRole(op *domain.OperatorContext, targetRole domain.Role, resource string) *domain.GatewayError {
	if targetRole == domain.RolePlatformAdmin && (op == nil || op.Role != domain.OperatorRolePlatformAdmin) {
		return &domain.GatewayError{
			StatusCode: http.StatusForbidden,
			Type:       domain.ErrorTypePermission,
			Code:       errCodePlatformAdminRequired,
			Message:    fmt.Sprintf("Only platform_admin can modify %s with platform_admin role", resource),
		}
	}
	if op != nil && op.Role == domain.OperatorRoleTeamAdmin && IsPrivilegedOrgOrPlatformRole(targetRole) {
		return &domain.GatewayError{
			StatusCode: http.StatusForbidden,
			Type:       domain.ErrorTypePermission,
			Code:       errCodeInsufficientPerms,
			Message:    fmt.Sprintf("team_admin cannot modify %s with organization-wide or platform roles", resource),
		}
	}
	return nil
}

// HasDisallowedTeamAdminEndpoint reports whether endpoints include wildcard, /admin, or /scim paths.
func HasDisallowedTeamAdminEndpoint(endpoints []string) bool {
	for _, ep := range endpoints {
		trimmed := strings.TrimSpace(ep)
		if trimmed == "*" || trimmed == "/*" || strings.HasPrefix(trimmed, "/scim") || strings.HasPrefix(trimmed, "/admin") {
			return true
		}
	}
	return false
}

// NormalizeRoutingTags trims whitespace and removes empty routing tags while preserving nil vs empty slice.
func NormalizeRoutingTags(tags []string) []string {
	if tags == nil {
		return nil
	}
	out := make([]string, 0, len(tags))
	for _, t := range tags {
		t = strings.TrimSpace(t)
		if t != "" {
			out = append(out, t)
		}
	}
	return out
}

// ValidateThrottleRequiresRateLimit rejects enabling throttle_on_budget_exceeded without positive RPM/TPM limits.
func ValidateThrottleRequiresRateLimit(throttle bool, rpm, tpm int) error {
	if !throttle || rpm > 0 || tpm > 0 {
		return nil
	}
	return &domain.GatewayError{
		StatusCode: http.StatusBadRequest,
		Type:       domain.ErrorTypeInvalidRequest,
		Code:       "throttle_requires_rate_limit",
		Message:    "throttle_on_budget_exceeded requires a positive rpm_limit or tpm_limit; budget-only scopes must remain hard-denied",
	}
}

// ValidateGuardrailPolicy validates legacy org guardrail actions, regex patterns, and keywords.
func ValidateGuardrailPolicy(pol *domain.GuardrailPolicy) *domain.GatewayError {
	if pol == nil {
		return nil
	}
	for _, field := range []struct {
		name   string
		action domain.GuardrailAction
	}{
		{name: "prompt_injection_action", action: pol.PromptInjectionAction},
		{name: "pii_action", action: pol.PIIAction},
		{name: "secret_action", action: pol.SecretAction},
		{name: "toxicity_action", action: pol.ToxicityAction},
	} {
		if field.action == "" {
			continue
		}
		if field.name == "prompt_injection_action" && field.action == domain.GuardrailActionRedact {
			return &domain.GatewayError{
				StatusCode: http.StatusBadRequest,
				Type:       domain.ErrorTypeInvalidRequest,
				Code:       "invalid_guardrail_action",
				Message:    `prompt_injection_action does not support "redact"; use "block" or "audit"`,
			}
		}
		switch field.action {
		case domain.GuardrailActionBlock, domain.GuardrailActionRedact, domain.GuardrailActionAudit:
		default:
			return &domain.GatewayError{
				StatusCode: http.StatusBadRequest,
				Type:       domain.ErrorTypeInvalidRequest,
				Code:       "invalid_guardrail_action",
				Message:    fmt.Sprintf("unsupported %s %q", field.name, field.action),
			}
		}
	}
	if err := guardrails.ValidateBlockedPatterns(pol.BlockedPatterns); err != nil {
		return &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "invalid_guardrail_pattern",
			Message:    err.Error(),
		}
	}
	if err := guardrails.ValidateBlockedKeywords(pol.BlockedKeywords); err != nil {
		return &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "invalid_guardrail_keyword",
			Message:    err.Error(),
		}
	}
	return nil
}

// ValidateCredentialBaseURL validates an optional custom upstream base URL against the SSRF policy.
func ValidateCredentialBaseURL(raw string, pol *network.Policy) (string, error) {
	if strings.TrimSpace(raw) == "" {
		return "", nil
	}
	if pol == nil {
		var err error
		pol, err = network.NewPolicy(config.OutboundSSRFConfig{})
		if err != nil {
			return "", err
		}
	}
	return adapter.ValidateAndResolveBaseURL(raw, "", pol)
}

// AuthorizeCustomBaseURL enforces platform_admin when privileged outbound network relaxations are enabled.
func AuthorizeCustomBaseURL(cfg *config.Config, op *domain.OperatorContext, cleanBaseURL string) *domain.GatewayError {
	if cleanBaseURL != "" && cfg != nil {
		ssrf := cfg.Security.Network.OutboundSSRF
		privilegedNetworkPolicy := ssrf.AllowPrivateNetworks ||
			len(ssrf.AllowedPrivateCIDRs) > 0 ||
			ssrf.AllowLoopbackHTTP ||
			ssrf.AllowInsecureHTTP
		if privilegedNetworkPolicy && (op == nil || op.Role != domain.OperatorRolePlatformAdmin) {
			return &domain.GatewayError{
				StatusCode: http.StatusForbidden,
				Type:       domain.ErrorTypePermission,
				Code:       errCodePlatformAdminRequired,
				Message:    "Custom BaseURL with private, loopback, or insecure HTTP network access requires platform_admin role",
			}
		}
	}
	return nil
}

// ValidateCredentialHeaders rejects empty, control-character, or reserved custom HTTP headers.
func ValidateCredentialHeaders(headers map[string]string) *domain.GatewayError {
	for rawKey, rawVal := range headers {
		k := strings.TrimSpace(rawKey)
		if k == "" {
			return &domain.GatewayError{
				StatusCode: http.StatusBadRequest,
				Type:       domain.ErrorTypeInvalidRequest,
				Code:       "invalid_credential_header",
				Message:    "Custom credential header names cannot be empty",
			}
		}
		if adapter.HasUnsafeHeaderChars(rawKey) {
			return &domain.GatewayError{
				StatusCode: http.StatusBadRequest,
				Type:       domain.ErrorTypeInvalidRequest,
				Code:       "invalid_credential_header",
				Message:    "Custom credential header names must not contain control characters",
			}
		}
		if adapter.HasUnsafeHeaderChars(rawVal) {
			return &domain.GatewayError{
				StatusCode: http.StatusBadRequest,
				Type:       domain.ErrorTypeInvalidRequest,
				Code:       "invalid_credential_header",
				Message:    fmt.Sprintf("Custom credential header %q value must not contain control characters", k),
			}
		}
		if adapter.IsReservedCustomHeader(k) {
			return &domain.GatewayError{
				StatusCode: http.StatusBadRequest,
				Type:       domain.ErrorTypeInvalidRequest,
				Code:       "invalid_credential_header",
				Message:    fmt.Sprintf("Custom credential header %q is reserved and cannot be overridden", k),
			}
		}
	}
	return nil
}

// SanitizeCredentialForResponse returns a copy of cred with custom header values redacted.
func SanitizeCredentialForResponse(cred *domain.ProviderCredential) *domain.ProviderCredential {
	if cred == nil {
		return nil
	}
	cp := *cred
	cp.Headers = RedactHeaders(cred.Headers)
	return &cp
}

// ValidateModelGroupFields validates model group strategy, fallbacks, and retry/cooldown fields.
func ValidateModelGroupFields(mg *domain.ModelGroup) error {
	if mg == nil {
		return errors.New("model group payload is required")
	}
	if mg.RoutingStrategy != "" {
		normalized := domain.NormalizeRoutingStrategy(mg.RoutingStrategy)
		if !domain.IsValidRoutingStrategy(normalized) {
			return fmt.Errorf("unsupported routing_strategy %q", mg.RoutingStrategy)
		}
		mg.RoutingStrategy = normalized
	}
	for _, pair := range []struct {
		name    string
		targets []domain.FallbackTarget
	}{
		{"context_window_fallbacks", mg.ContextWindowFallbacks},
		{"content_policy_fallbacks", mg.ContentPolicyFallbacks},
		{"fallback_targets", mg.FallbackTargets},
		{"saturation_fallbacks", mg.SaturationFallbacks},
	} {
		for _, ft := range pair.targets {
			if strings.TrimSpace(ft.GroupAliasOrID) == "" {
				return fmt.Errorf("%s entries must specify a non-empty target", pair.name)
			}
		}
	}
	if mg.CooldownPolicy != nil && (mg.CooldownPolicy.FailureRateThreshold < 0 || mg.CooldownPolicy.FailureRateThreshold > 1) {
		return errors.New("cooldown_policy.failure_rate_threshold must be between 0 and 1")
	}
	if mg.MaxRetries < 0 || mg.CooldownSeconds < 0 || mg.FailureThreshold < 0 {
		return errors.New("max_retries, cooldown_seconds, and failure_threshold cannot be negative")
	}
	return nil
}

// ValidateDeploymentFields validates deployment weights, capacity limits, budget period, status, and tags.
func ValidateDeploymentFields(dep *domain.Deployment) error {
	if dep == nil {
		return errors.New("deployment payload is required")
	}
	if dep.Weight < 0 {
		return errors.New("weight cannot be negative")
	}
	if dep.RPMCapacity < 0 || dep.TPMCapacity < 0 || dep.ITPMCapacity < 0 || dep.OTPMCapacity < 0 || dep.MaxParallelRequests < 0 {
		return errors.New("deployment capacity limits cannot be negative")
	}
	if dep.TimeoutMs < 0 || dep.Priority < 0 {
		return errors.New("timeout_ms and priority cannot be negative")
	}
	if dep.MaxBudgetMicros < 0 {
		return errors.New("max_budget_micros cannot be negative")
	}
	if err := validateDeploymentEnums(dep); err != nil {
		return err
	}
	if len(dep.Tags) > 0 {
		cleanTags := make([]string, 0, len(dep.Tags))
		for _, t := range dep.Tags {
			if trimmed := strings.TrimSpace(t); trimmed != "" {
				cleanTags = append(cleanTags, trimmed)
			}
		}
		dep.Tags = cleanTags
	}
	return nil
}

func validateDeploymentEnums(dep *domain.Deployment) error {
	if dep.BudgetResetPeriod != "" {
		switch domain.BudgetResetPeriod(dep.BudgetResetPeriod) {
		case domain.BudgetResetDaily, domain.BudgetResetMonthly, domain.BudgetResetNever:
		default:
			return errors.New("budget_reset_period must be daily, monthly, or never")
		}
	}
	if dep.Status != "" {
		switch dep.Status {
		case domain.DeploymentStatusActive, domain.DeploymentStatusCooldown, domain.DeploymentStatusDisabled:
		default:
			return errors.New("status must be active, cooldown, or disabled")
		}
	}
	return nil
}

// TranslateStorageLookupError maps storage.ErrNotFound and storage.ErrConflict to GatewayError values.
func TranslateStorageLookupError(err error, notFoundCode, notFoundMsg string) error {
	if errors.Is(err, storage.ErrNotFound) {
		return &domain.GatewayError{
			StatusCode: http.StatusNotFound,
			Type:       domain.ErrorTypeNotFound,
			Code:       notFoundCode,
			Message:    notFoundMsg,
		}
	}
	if errors.Is(err, storage.ErrConflict) {
		return &domain.GatewayError{
			StatusCode: http.StatusConflict,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "conflict",
			Message:    err.Error(),
		}
	}
	return err
}

func conflictGatewayError(err error, code, message string) error {
	if errors.Is(err, storage.ErrConflict) {
		return &domain.GatewayError{
			StatusCode: http.StatusConflict,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       code,
			Message:    message,
		}
	}
	return err
}
