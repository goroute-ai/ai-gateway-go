package controlplane

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/goroute-ai/ai-gateway-go/internal/auth"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

// AccessRuleStore is the narrow store interface for AccessRuleService.
type AccessRuleStore interface {
	GetOrganization(ctx context.Context, id string) (*domain.Organization, error)
}

// AccessRuleRBACInvalidator invalidates cached dynamic access rules per org.
type AccessRuleRBACInvalidator interface {
	InvalidateAccessGroupRules(ctx context.Context, orgID string)
}

// AccessRuleServiceDeps configures dependencies for AccessRuleService.
type AccessRuleServiceDeps struct {
	Store    AccessRuleStore
	RuleRepo storage.AccessRuleRepository
	RBAC     AccessRuleRBACInvalidator
	Audit    AuditRecorder
}

// AccessRuleService orchestrates dynamic access group rule CRUD.
type AccessRuleService struct {
	store    AccessRuleStore
	ruleRepo storage.AccessRuleRepository
	rbac     AccessRuleRBACInvalidator
	audit    AuditRecorder
}

// NewAccessRuleService constructs an AccessRuleService backed by narrow store contracts.
func NewAccessRuleService(deps AccessRuleServiceDeps) *AccessRuleService {
	return &AccessRuleService{
		store:    deps.Store,
		ruleRepo: deps.RuleRepo,
		rbac:     deps.RBAC,
		audit:    deps.Audit,
	}
}

// Store returns the underlying AccessRuleStore for dynamic test-double identity checks.
func (s *AccessRuleService) Store() AccessRuleStore { return s.store }

// CreateAccessRuleInput defines fields for creating a dynamic access group rule.
type CreateAccessRuleInput struct {
	ID                string                    `json:"id,omitempty"`
	OrgID             string                    `json:"org_id,omitempty"`
	Name              string                    `json:"name"`
	Attribute         string                    `json:"attribute"`
	Operator          domain.AccessRuleOperator `json:"operator"`
	Value             string                    `json:"value"`
	AllowedModels     []string                  `json:"allowed_models,omitempty"`
	AllowedMCPServers []string                  `json:"allowed_mcp_servers,omitempty"`
	AllowedMCPTools   []string                  `json:"allowed_mcp_tools,omitempty"`
	AllowedA2AAgents  []string                  `json:"allowed_a2a_agents,omitempty"`
	AccessGroupID     string                    `json:"access_group_id,omitempty"`
	Priority          int                       `json:"priority,omitempty"`
	IsActive          *bool                     `json:"is_active,omitempty"`
}

func errAccessRulesUnsupported() *domain.GatewayError {
	return &domain.GatewayError{
		StatusCode: http.StatusNotImplemented,
		Type:       domain.ErrorTypeServer,
		Code:       "access_rules_unsupported",
		Message:    "Configured storage repository does not support dynamic access group rules",
	}
}

// CreateRule validates and persists a dynamic access group rule.
func (s *AccessRuleService) CreateRule(ctx context.Context, orgID string, in CreateAccessRuleInput) (*domain.AccessGroupRule, error) {
	if orgID == "" {
		return nil, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: "missing_org_id", Message: errMsgOrgIDRequired}
	}
	if s.ruleRepo == nil {
		return nil, errAccessRulesUnsupported()
	}
	if _, err := s.store.GetOrganization(ctx, orgID); err != nil {
		return nil, &domain.GatewayError{StatusCode: http.StatusNotFound, Type: domain.ErrorTypeNotFound, Code: "organization_not_found", Message: "Organization not found"}
	}
	isActive := true
	if in.IsActive != nil {
		isActive = *in.IsActive
	}
	rule := &domain.AccessGroupRule{
		ID:                strings.TrimSpace(in.ID),
		OrgID:             orgID,
		Name:              in.Name,
		Attribute:         in.Attribute,
		Operator:          in.Operator,
		Value:             in.Value,
		AllowedModels:     in.AllowedModels,
		AllowedMCPServers: in.AllowedMCPServers,
		AllowedMCPTools:   in.AllowedMCPTools,
		AllowedA2AAgents:  in.AllowedA2AAgents,
		AccessGroupID:     in.AccessGroupID,
		Priority:          in.Priority,
		IsActive:          isActive,
	}
	if err := auth.ValidateAccessGroupRule(rule); err != nil {
		return nil, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: "invalid_access_group_rule", Message: err.Error()}
	}
	if err := s.ruleRepo.CreateAccessGroupRule(ctx, rule); err != nil {
		return nil, conflictGatewayError(err, "access_group_rule_conflict", "An access group rule with this id already exists")
	}
	if s.rbac != nil {
		s.rbac.InvalidateAccessGroupRules(ctx, rule.OrgID)
	}
	if s.audit != nil {
		s.audit.AuditWithDiff(ctx, rule.OrgID, "access_group_rule.created", "access_group_rule", rule.ID, map[string]any{
			fieldName:         rule.Name,
			"attribute":       rule.Attribute,
			"operator":        rule.Operator,
			"access_group_id": rule.AccessGroupID,
			"allowed_models":  rule.AllowedModels,
			"priority":        rule.Priority,
			fieldIsActive:     rule.IsActive,
		}, nil, rule)
	}
	return rule, nil
}

// ListRules lists dynamic access group rules for an organization.
func (s *AccessRuleService) ListRules(ctx context.Context, orgID string, activeOnly bool) ([]*domain.AccessGroupRule, error) {
	if s.ruleRepo == nil {
		return nil, errAccessRulesUnsupported()
	}
	rules, err := s.ruleRepo.ListAccessGroupRules(ctx, orgID, activeOnly)
	if err != nil {
		return nil, err
	}
	if rules == nil {
		return []*domain.AccessGroupRule{}, nil
	}
	return rules, nil
}

// GetRule fetches a dynamic access group rule by ID.
func (s *AccessRuleService) GetRule(ctx context.Context, id string) (*domain.AccessGroupRule, error) {
	if s.ruleRepo == nil {
		return nil, errAccessRulesUnsupported()
	}
	return s.ruleRepo.GetAccessGroupRule(ctx, id)
}

// DeleteRule deletes an authorized dynamic access group rule and invalidates RBAC caches.
func (s *AccessRuleService) DeleteRule(ctx context.Context, existing *domain.AccessGroupRule) error {
	if s.ruleRepo == nil {
		return errAccessRulesUnsupported()
	}
	if err := s.ruleRepo.DeleteAccessGroupRule(ctx, existing.ID); err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			return &domain.GatewayError{StatusCode: http.StatusNotFound, Type: domain.ErrorTypeNotFound, Code: "access_group_rule_not_found", Message: "Access group rule not found"}
		}
		return err
	}
	if s.rbac != nil {
		s.rbac.InvalidateAccessGroupRules(ctx, existing.OrgID)
	}
	if s.audit != nil {
		s.audit.AuditWithDiff(ctx, existing.OrgID, "access_group_rule.deleted", "access_group_rule", existing.ID, map[string]any{
			fieldName:         existing.Name,
			"attribute":       existing.Attribute,
			"operator":        existing.Operator,
			"access_group_id": existing.AccessGroupID,
		}, existing, nil)
	}
	return nil
}
