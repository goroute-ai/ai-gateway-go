package controlplane

import (
	"context"
	"fmt"
	"net/http"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
)

// OrgService orchestrates organization CRUD, provider subscriptions, model policies,
// and legacy organization guardrail policies.
type OrgService struct {
	store              OrgStore
	rbac               RBACInvalidator
	audit              AuditRecorder
	validateWebhookURL func(ctx context.Context, raw string) (string, error)
}

// OrgServiceDeps configures dependencies for OrgService.
type OrgServiceDeps struct {
	Store              OrgStore
	RBAC               RBACInvalidator
	Audit              AuditRecorder
	ValidateWebhookURL func(ctx context.Context, raw string) (string, error)
}

// NewOrgService constructs an OrgService backed by narrow store and collaborator interfaces.
func NewOrgService(deps OrgServiceDeps) *OrgService {
	return &OrgService{
		store:              deps.Store,
		rbac:               deps.RBAC,
		audit:              deps.Audit,
		validateWebhookURL: deps.ValidateWebhookURL,
	}
}

// Store returns the underlying OrgStore for dynamic test-double identity checks.
func (s *OrgService) Store() OrgStore { return s.store }

// CreateOrg validates and persists a new organization.
func (s *OrgService) CreateOrg(ctx context.Context, org *domain.Organization) (*domain.Organization, error) {
	if org == nil {
		return nil, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Message: "organization payload is required"}
	}
	if org.SoftBudgetMicros < 0 {
		return nil, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: errCodeInvalidSoftBudget, Message: errMsgSoftBudgetNegative}
	}
	if org.SelfServeBudgetPolicy != "" && !org.SelfServeBudgetPolicy.IsValid() {
		return nil, &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "invalid_self_serve_budget_policy",
			Message:    "self_serve_budget_policy must be disabled, lower_only, or ceiling",
		}
	}
	if gwErr := ValidateThrottleRequiresRateLimit(org.ThrottleOnBudgetExceeded, org.RPMLimit, org.TPMLimit); gwErr != nil {
		return nil, gwErr
	}
	if org.LifecycleWebhookURL != "" && s.validateWebhookURL != nil {
		cleanWebhook, err := s.validateWebhookURL(ctx, org.LifecycleWebhookURL)
		if err != nil {
			return nil, err
		}
		org.LifecycleWebhookURL = cleanWebhook
	}
	org.IsActive = true
	if org.BudgetResetPeriod == "" {
		org.BudgetResetPeriod = domain.BudgetResetMonthly
	}
	if err := s.store.CreateOrganization(ctx, org); err != nil {
		return nil, conflictGatewayError(err, "organization_already_exists", fmt.Sprintf("Organization with slug %q already exists", org.Slug))
	}
	if s.audit != nil {
		s.audit.AuditWithDiff(ctx, org.ID, "organization.created", "organization", org.ID, map[string]any{"name": org.Name}, nil, org)
	}
	return org, nil
}

// GetOrg fetches a single organization by ID.
func (s *OrgService) GetOrg(ctx context.Context, orgID string) (*domain.Organization, error) {
	return s.store.GetOrganization(ctx, orgID)
}

// ListOrgs lists all organizations.
func (s *OrgService) ListOrgs(ctx context.Context) ([]*domain.Organization, error) {
	return s.store.ListOrganizations(ctx)
}

// SetOrgSubscription updates an organization's Layer 2 provider subscription.
func (s *OrgService) SetOrgSubscription(ctx context.Context, orgID string, sub *domain.OrgProviderSubscription) (*domain.OrgProviderSubscription, error) {
	sub.OrgID = orgID
	var beforeSub *domain.OrgProviderSubscription
	if subs, err := s.store.GetOrgProviderSubscriptions(ctx, orgID); err == nil {
		for _, item := range subs {
			if item != nil && item.Provider == sub.Provider {
				cp := *item
				beforeSub = &cp
				break
			}
		}
	}
	if err := s.store.SetOrgProviderSubscription(ctx, sub); err != nil {
		return nil, err
	}
	if s.rbac != nil {
		s.rbac.InvalidateOrgPolicies(ctx, orgID)
	}
	if s.audit != nil {
		s.audit.AuditWithDiff(ctx, orgID, "organization.subscription.updated", "org_provider_subscription", string(sub.Provider), map[string]any{
			fieldProvider:     sub.Provider,
			"is_enabled":      sub.IsEnabled,
			"auto_enable_new": sub.AutoEnableNew,
		}, beforeSub, sub)
	}
	return sub, nil
}

// GetOrgSubscriptions returns all Layer 2 provider subscriptions for an organization.
func (s *OrgService) GetOrgSubscriptions(ctx context.Context, orgID string) ([]*domain.OrgProviderSubscription, error) {
	return s.store.GetOrgProviderSubscriptions(ctx, orgID)
}

// SetOrgModelPolicy updates an organization's Layer 3 model policy.
func (s *OrgService) SetOrgModelPolicy(ctx context.Context, orgID string, pol *domain.OrgModelPolicy) (*domain.OrgModelPolicy, error) {
	pol.OrgID = orgID
	var beforePol *domain.OrgModelPolicy
	if pols, err := s.store.GetOrgModelPolicies(ctx, orgID); err == nil {
		for _, item := range pols {
			if item != nil && item.GlobalModelID == pol.GlobalModelID {
				cp := *item
				beforePol = &cp
				break
			}
		}
	}
	if err := s.store.SetOrgModelPolicy(ctx, pol); err != nil {
		return nil, err
	}
	if s.rbac != nil {
		s.rbac.InvalidateOrgPolicies(ctx, orgID)
	}
	if s.audit != nil {
		s.audit.AuditWithDiff(ctx, orgID, "organization.model_policy.updated", "org_model_policy", pol.GlobalModelID, map[string]any{
			"global_model_id": pol.GlobalModelID,
			"is_enabled":      pol.IsEnabled,
		}, beforePol, pol)
	}
	return pol, nil
}

// GetOrgModelPolicies returns all Layer 3 model policies for an organization.
func (s *OrgService) GetOrgModelPolicies(ctx context.Context, orgID string) ([]*domain.OrgModelPolicy, error) {
	return s.store.GetOrgModelPolicies(ctx, orgID)
}

// SetGuardrailPolicy validates and persists an organization's legacy guardrail policy.
func (s *OrgService) SetGuardrailPolicy(ctx context.Context, orgID string, pol *domain.GuardrailPolicy) (*domain.GuardrailPolicy, error) {
	pol.OrgID = orgID
	if gwErr := ValidateGuardrailPolicy(pol); gwErr != nil {
		return nil, gwErr
	}
	beforePol, _ := s.store.GetGuardrailPolicy(ctx, orgID)
	if err := s.store.SetGuardrailPolicy(ctx, pol); err != nil {
		return nil, err
	}
	if s.audit != nil {
		s.audit.AuditWithDiff(ctx, orgID, "organization.guardrails.updated", "guardrail_policy", orgID, map[string]any{
			"enable_prompt_injection": pol.EnablePromptInjection,
			"prompt_injection_action": pol.PromptInjectionAction,
			"enable_pii_detection":    pol.EnablePIIDetection,
			"pii_action":              pol.PIIAction,
			"enable_secret_detection": pol.EnableSecretDetection,
			"secret_action":           pol.SecretAction,
			"redact_output_pii":       pol.RedactOutputPII,
		}, beforePol, pol)
	}
	return pol, nil
}

// GetGuardrailPolicy returns an organization's legacy guardrail policy (or an empty default).
func (s *OrgService) GetGuardrailPolicy(ctx context.Context, orgID string) (*domain.GuardrailPolicy, error) {
	pol, err := s.store.GetGuardrailPolicy(ctx, orgID)
	if err != nil {
		return nil, err
	}
	if pol == nil {
		pol = &domain.GuardrailPolicy{OrgID: orgID}
	}
	return pol, nil
}
