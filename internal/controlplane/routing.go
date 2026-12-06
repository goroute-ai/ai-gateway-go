package controlplane

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

// RoutingAdminServiceDeps configures dependencies for RoutingAdminService.
type RoutingAdminServiceDeps struct {
	Store            RoutingStore
	StrictPostgres   bool
	Audit            AuditRecorder
	Invalidator      CacheInvalidator
	DepBudgetEvictor DeploymentBudgetEvictor
	OnGroupDeleted   func(groupID string)
	OnDeployDeleted  func(depID string)
}

// RoutingAdminService orchestrates Layer 4 model group and deployment CRUD.
type RoutingAdminService struct {
	store            RoutingStore
	strictPostgres   bool
	audit            AuditRecorder
	invalidator      CacheInvalidator
	depBudgetEvictor DeploymentBudgetEvictor
	onGroupDeleted   func(groupID string)
	onDeployDeleted  func(depID string)
}

// NewRoutingAdminService constructs a RoutingAdminService backed by a narrow RoutingStore.
func NewRoutingAdminService(deps RoutingAdminServiceDeps) *RoutingAdminService {
	return &RoutingAdminService{
		store:            deps.Store,
		strictPostgres:   deps.StrictPostgres,
		audit:            deps.Audit,
		invalidator:      deps.Invalidator,
		depBudgetEvictor: deps.DepBudgetEvictor,
		onGroupDeleted:   deps.OnGroupDeleted,
		onDeployDeleted:  deps.OnDeployDeleted,
	}
}

// Store returns the underlying RoutingStore for dynamic test-double identity checks.
func (s *RoutingAdminService) Store() RoutingStore { return s.store }

// ModelGroupPatch describes partial updates to a model group.
type ModelGroupPatch struct {
	Alias                  *string                  `json:"alias,omitempty"`
	Description            *string                  `json:"description,omitempty"`
	RoutingStrategy        *string                  `json:"routing_strategy,omitempty"`
	FallbackGroupIDs       *[]string                `json:"fallback_group_ids,omitempty"`
	LegacyFallbackGroups   *[]string                `json:"fallback_groups,omitempty"`
	ContextWindowFallbacks *[]domain.FallbackTarget `json:"context_window_fallbacks,omitempty"`
	ContentPolicyFallbacks *[]domain.FallbackTarget `json:"content_policy_fallbacks,omitempty"`
	FallbackTargets        *[]domain.FallbackTarget `json:"fallback_targets,omitempty"`
	SaturationFallbacks    *[]domain.FallbackTarget `json:"saturation_fallbacks,omitempty"`
	DropUnsupportedParams  *bool                    `json:"drop_unsupported_params,omitempty"`
	DisableCooldowns       *bool                    `json:"disable_cooldowns,omitempty"`
	RetryPolicy            *domain.RetryPolicy      `json:"retry_policy,omitempty"`
	CooldownPolicy         *domain.CooldownPolicy   `json:"cooldown_policy,omitempty"`
	MaxRetries             *int                     `json:"max_retries,omitempty"`
	CooldownSeconds        *int                     `json:"cooldown_seconds,omitempty"`
	FailureThreshold       *int                     `json:"failure_threshold,omitempty"`
	IsActive               *bool                    `json:"is_active,omitempty"`
}

// DeploymentPatch describes partial updates to a deployment.
type DeploymentPatch struct {
	DeploymentName      *string   `json:"deployment_name,omitempty"`
	Region              *string   `json:"region,omitempty"`
	Weight              *int      `json:"weight,omitempty"`
	RPMCapacity         *int      `json:"rpm_capacity,omitempty"`
	TPMCapacity         *int      `json:"tpm_capacity,omitempty"`
	ITPMCapacity        *int      `json:"itpm_capacity,omitempty"`
	OTPMCapacity        *int      `json:"otpm_capacity,omitempty"`
	MaxParallelRequests *int      `json:"max_parallel_requests,omitempty"`
	TimeoutMs           *int      `json:"timeout_ms,omitempty"`
	Priority            *int      `json:"priority,omitempty"`
	Status              *string   `json:"status,omitempty"`
	Tags                *[]string `json:"tags,omitempty"`
	MaxBudgetMicros     *int64    `json:"max_budget_micros,omitempty"`
	BudgetResetPeriod   *string   `json:"budget_reset_period,omitempty"`
}

// CreateModelGroup validates and creates a new model group.
func (s *RoutingAdminService) CreateModelGroup(ctx context.Context, mg *domain.ModelGroup) (*domain.ModelGroup, error) {
	if err := ValidateModelGroupFields(mg); err != nil {
		return nil, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Message: err.Error()}
	}
	mg.IsActive = true
	if err := s.store.CreateModelGroup(ctx, mg); err != nil {
		return nil, TranslateStorageLookupError(err, errCodeModelGroupNotFound, errMsgModelGroupNotFound)
	}
	if s.invalidator != nil {
		s.invalidator.InvalidateRoutingCaches(ctx, storage.InvalidationEvent{EntityType: "model_group", EntityID: mg.ID, OrgID: mg.OrgID})
	}
	if s.audit != nil {
		s.audit.AuditWithDiff(ctx, mg.OrgID, "model_group.created", "model_group", mg.ID, map[string]any{"alias": mg.Alias, "strategy": mg.RoutingStrategy}, nil, mg)
	}
	return mg, nil
}

// ListModelGroups lists model groups for an organization.
func (s *RoutingAdminService) ListModelGroups(ctx context.Context, orgID string) ([]*domain.ModelGroup, error) {
	return s.store.ListModelGroups(ctx, orgID)
}

// GetModelGroup retrieves a model group by ID.
func (s *RoutingAdminService) GetModelGroup(ctx context.Context, groupID string) (*domain.ModelGroup, error) {
	return s.store.GetModelGroupByID(ctx, groupID)
}

// UpdateModelGroup applies patch fields to existing, validates, persists, and invalidates caches.
func (s *RoutingAdminService) UpdateModelGroup(ctx context.Context, existing *domain.ModelGroup, patch *ModelGroupPatch) (*domain.ModelGroup, error) {
	updated, err := applyModelGroupPatch(existing, patch)
	if err != nil {
		return nil, err
	}
	if err := ValidateModelGroupFields(&updated); err != nil {
		return nil, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Message: err.Error()}
	}
	if err := s.store.UpdateModelGroup(ctx, &updated); err != nil {
		return nil, TranslateStorageLookupError(err, errCodeModelGroupNotFound, errMsgModelGroupNotFound)
	}
	if s.invalidator != nil {
		s.invalidator.InvalidateRoutingCaches(ctx, storage.InvalidationEvent{EntityType: "model_group", EntityID: updated.ID, OrgID: updated.OrgID})
	}
	if s.audit != nil {
		s.audit.AuditWithDiff(ctx, updated.OrgID, "model_group.updated", "model_group", updated.ID, map[string]any{
			"alias":     updated.Alias,
			"strategy":  updated.RoutingStrategy,
			"is_active": updated.IsActive,
		}, existing, &updated)
	}
	return &updated, nil
}

func applyModelGroupPatch(existing *domain.ModelGroup, req *ModelGroupPatch) (domain.ModelGroup, error) {
	updated := *existing
	if req.Alias != nil {
		alias := strings.TrimSpace(*req.Alias)
		if alias == "" {
			return updated, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Message: "alias cannot be empty"}
		}
		updated.Alias = alias
	}
	if req.Description != nil {
		updated.Description = strings.TrimSpace(*req.Description)
	}
	if req.RoutingStrategy != nil {
		updated.RoutingStrategy = domain.RoutingStrategy(strings.TrimSpace(*req.RoutingStrategy))
	}
	applyModelGroupFallbacks(&updated, req)
	applyModelGroupPolicies(&updated, req)
	return updated, nil
}

func applyModelGroupFallbacks(updated *domain.ModelGroup, req *ModelGroupPatch) {
	if req.FallbackGroupIDs != nil {
		updated.FallbackGroupIDs = slices.Clone(*req.FallbackGroupIDs)
	} else if req.LegacyFallbackGroups != nil {
		updated.FallbackGroupIDs = slices.Clone(*req.LegacyFallbackGroups)
	}
	if req.ContextWindowFallbacks != nil {
		updated.ContextWindowFallbacks = slices.Clone(*req.ContextWindowFallbacks)
	}
	if req.ContentPolicyFallbacks != nil {
		updated.ContentPolicyFallbacks = slices.Clone(*req.ContentPolicyFallbacks)
	}
	if req.FallbackTargets != nil {
		updated.FallbackTargets = slices.Clone(*req.FallbackTargets)
	}
	if req.SaturationFallbacks != nil {
		updated.SaturationFallbacks = slices.Clone(*req.SaturationFallbacks)
	}
}

func applyModelGroupPolicies(updated *domain.ModelGroup, req *ModelGroupPatch) {
	if req.DropUnsupportedParams != nil {
		updated.DropUnsupportedParams = *req.DropUnsupportedParams
	}
	if req.DisableCooldowns != nil {
		updated.DisableCooldowns = *req.DisableCooldowns
	}
	if req.RetryPolicy != nil {
		rp := *req.RetryPolicy
		updated.RetryPolicy = &rp
	}
	if req.CooldownPolicy != nil {
		cp := *req.CooldownPolicy
		updated.CooldownPolicy = &cp
	}
	if req.MaxRetries != nil {
		updated.MaxRetries = *req.MaxRetries
	}
	if req.CooldownSeconds != nil {
		updated.CooldownSeconds = *req.CooldownSeconds
	}
	if req.FailureThreshold != nil {
		updated.FailureThreshold = *req.FailureThreshold
	}
	if req.IsActive != nil {
		updated.IsActive = *req.IsActive
	}
}

// DeleteModelGroup deletes an already-authorized model group, invalidating caches and router state.
func (s *RoutingAdminService) DeleteModelGroup(ctx context.Context, existing *domain.ModelGroup) error {
	if err := s.store.DeleteModelGroup(ctx, existing.ID); err != nil {
		return TranslateStorageLookupError(err, errCodeModelGroupNotFound, errMsgModelGroupNotFound)
	}
	if s.invalidator != nil {
		s.invalidator.InvalidateRoutingCaches(ctx, storage.InvalidationEvent{EntityType: "model_group", EntityID: existing.ID, OrgID: existing.OrgID})
	}
	if s.onGroupDeleted != nil {
		s.onGroupDeleted(existing.ID)
	}
	if s.audit != nil {
		s.audit.AuditWithDiff(ctx, existing.OrgID, "model_group.deleted", "model_group", existing.ID, map[string]any{"alias": existing.Alias}, existing, nil)
	}
	return nil
}

// ResolveDeploymentOrgID resolves the owning organization ID for a model group ID.
func (s *RoutingAdminService) ResolveDeploymentOrgID(ctx context.Context, modelGroupID string) string {
	if strings.TrimSpace(modelGroupID) == "" {
		return ""
	}
	if mg, err := s.store.GetModelGroupByID(ctx, modelGroupID); err == nil && mg != nil {
		return mg.OrgID
	}
	return ""
}

// CreateDeployment validates model group, catalogue entry, credential binding, and creates a deployment.
func (s *RoutingAdminService) CreateDeployment(ctx context.Context, dep *domain.Deployment, authorize func(orgID string) error) (*domain.Deployment, error) {
	if err := ValidateDeploymentFields(dep); err != nil {
		return nil, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Message: err.Error()}
	}
	targetOrgID, err := s.resolveCreateDeploymentOrg(ctx, dep.ModelGroupID)
	if err != nil {
		return nil, err
	}
	if err := authorize(targetOrgID); err != nil {
		return nil, err
	}
	gm, err := s.lookupDeploymentGlobalModel(ctx, dep.GlobalModelID)
	if err != nil {
		return nil, err
	}
	if err := s.resolveAndValidateDeploymentCredential(ctx, dep, gm, targetOrgID); err != nil {
		return nil, err
	}
	dep.Status = domain.DeploymentStatusActive
	if err := s.store.CreateDeployment(ctx, dep); err != nil {
		return nil, err
	}
	if s.invalidator != nil {
		s.invalidator.InvalidateRoutingCaches(ctx, storage.InvalidationEvent{EntityType: "deployment", EntityID: dep.ID, OrgID: targetOrgID})
	}
	if s.audit != nil {
		s.audit.AuditWithDiff(ctx, targetOrgID, "deployment.created", "deployment", dep.ID, map[string]any{
			"model_group_id":  dep.ModelGroupID,
			"global_model_id": dep.GlobalModelID,
			"credential_id":   dep.CredentialID,
			"priority":        dep.Priority,
			"weight":          dep.Weight,
		}, nil, dep)
	}
	return dep, nil
}

func (s *RoutingAdminService) resolveCreateDeploymentOrg(ctx context.Context, modelGroupID string) (string, error) {
	if modelGroupID == "" {
		return "", nil
	}
	mg, err := s.store.GetModelGroupByID(ctx, modelGroupID)
	if err != nil || mg == nil {
		return "", &domain.GatewayError{
			StatusCode: http.StatusNotFound,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       errCodeModelGroupNotFound,
			Message:    errMsgModelGroupNotFound,
		}
	}
	return mg.OrgID, nil
}

func (s *RoutingAdminService) lookupDeploymentGlobalModel(ctx context.Context, globalModelID string) (*domain.GlobalModel, error) {
	gm, err := s.store.GetGlobalModel(ctx, globalModelID)
	if s.strictPostgres && (err != nil || gm == nil) {
		return nil, &domain.GatewayError{
			StatusCode: http.StatusNotFound,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "global_model_not_found",
			Message:    fmt.Sprintf("Global model %q not found in catalogue", globalModelID),
		}
	}
	return gm, nil
}

func (s *RoutingAdminService) resolveAndValidateDeploymentCredential(ctx context.Context, dep *domain.Deployment, gm *domain.GlobalModel, targetOrgID string) error {
	if dep.CredentialID == "" {
		if err := s.autoSelectDeploymentCredential(ctx, dep, gm, targetOrgID); err != nil {
			return err
		}
	}
	if dep.CredentialID == "" {
		return nil
	}
	cred, err := s.store.GetProviderCredential(ctx, dep.CredentialID)
	if err != nil || cred == nil {
		return &domain.GatewayError{
			StatusCode: http.StatusNotFound,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "provider_credential_not_found",
			Message:    "Provider credential not found",
		}
	}
	if targetOrgID != "" && cred.OrgID != targetOrgID {
		return &domain.GatewayError{
			StatusCode: http.StatusForbidden,
			Type:       domain.ErrorTypePermission,
			Code:       "cross_tenant_credential",
			Message:    "Provider credential does not belong to target organization",
		}
	}
	return nil
}

func (s *RoutingAdminService) autoSelectDeploymentCredential(ctx context.Context, dep *domain.Deployment, gm *domain.GlobalModel, targetOrgID string) error {
	var providerHint domain.ProviderType
	if gm != nil {
		providerHint = gm.Provider
	} else if parsedProv, _, _ := config.ParseProviderModel(dep.GlobalModelID); parsedProv != "" {
		providerHint = parsedProv
	}
	if providerHint == "" || targetOrgID == "" {
		if s.strictPostgres {
			return &domain.GatewayError{
				StatusCode: http.StatusBadRequest,
				Type:       domain.ErrorTypeInvalidRequest,
				Code:       "provider_credential_required",
				Message:    "credential_id is required when provider cannot be resolved unambiguously",
			}
		}
		return nil
	}
	creds, err := s.store.ListProviderCredentials(ctx, targetOrgID)
	if err != nil {
		return err
	}
	var matches []*domain.ProviderCredential
	for _, c := range creds {
		if c != nil && c.IsActive && c.Provider == providerHint {
			matches = append(matches, c)
		}
	}
	switch len(matches) {
	case 1:
		dep.CredentialID = matches[0].ID
		return nil
	case 0:
		if s.strictPostgres {
			return &domain.GatewayError{
				StatusCode: http.StatusBadRequest,
				Type:       domain.ErrorTypeInvalidRequest,
				Code:       "provider_credential_required",
				Message:    fmt.Sprintf("No active provider credential configured for %q in target organization; create one or specify credential_id", providerHint),
			}
		}
		return nil
	default:
		return &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "ambiguous_provider_credential",
			Message:    fmt.Sprintf("Multiple active credentials exist for provider %q; specify credential_id explicitly", providerHint),
		}
	}
}

// ListDeployments lists deployments for a specific model group or across all groups.
func (s *RoutingAdminService) ListDeployments(ctx context.Context, groupID string) ([]*domain.Deployment, error) {
	if groupID != "" {
		return s.store.ListDeploymentsByGroup(ctx, groupID)
	}
	return s.store.ListAllDeployments(ctx)
}

// GetDeployment retrieves a deployment by ID.
func (s *RoutingAdminService) GetDeployment(ctx context.Context, depID string) (*domain.Deployment, error) {
	return s.store.GetDeployment(ctx, depID)
}

// PatchDeployment applies partial updates to an authorized deployment.
func (s *RoutingAdminService) PatchDeployment(ctx context.Context, existing *domain.Deployment, targetOrgID string, req *DeploymentPatch) (*domain.Deployment, error) {
	updated := applyDeploymentPatch(existing, req)
	if err := ValidateDeploymentFields(&updated); err != nil {
		return nil, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Message: err.Error()}
	}
	if err := s.store.UpdateDeployment(ctx, &updated); err != nil {
		return nil, TranslateStorageLookupError(err, errCodeDeploymentNotFound, errMsgDeploymentNotFound)
	}
	if s.depBudgetEvictor != nil {
		s.depBudgetEvictor.ForgetDeploymentPeriod(updated.ID)
	}
	if s.invalidator != nil {
		s.invalidator.InvalidateRoutingCaches(ctx, storage.InvalidationEvent{EntityType: "deployment", EntityID: updated.ID, OrgID: targetOrgID})
	}
	if s.audit != nil {
		s.audit.AuditWithDiff(ctx, targetOrgID, "deployment.updated", "deployment", updated.ID, map[string]any{
			"status":                updated.Status,
			"weight":                updated.Weight,
			"priority":              updated.Priority,
			"max_parallel_requests": updated.MaxParallelRequests,
		}, existing, &updated)
	}
	return &updated, nil
}

func applyDeploymentPatch(existing *domain.Deployment, req *DeploymentPatch) domain.Deployment {
	updated := *existing
	if req.DeploymentName != nil {
		updated.DeploymentName = strings.TrimSpace(*req.DeploymentName)
	}
	if req.Region != nil {
		updated.Region = strings.TrimSpace(*req.Region)
	}
	if req.Weight != nil {
		updated.Weight = *req.Weight
	}
	if req.RPMCapacity != nil {
		updated.RPMCapacity = *req.RPMCapacity
	}
	if req.TPMCapacity != nil {
		updated.TPMCapacity = *req.TPMCapacity
	}
	if req.ITPMCapacity != nil {
		updated.ITPMCapacity = *req.ITPMCapacity
	}
	if req.OTPMCapacity != nil {
		updated.OTPMCapacity = *req.OTPMCapacity
	}
	if req.MaxParallelRequests != nil {
		updated.MaxParallelRequests = *req.MaxParallelRequests
	}
	if req.TimeoutMs != nil {
		updated.TimeoutMs = *req.TimeoutMs
	}
	if req.Priority != nil {
		updated.Priority = *req.Priority
	}
	if req.Status != nil {
		updated.Status = domain.DeploymentStatus(strings.ToLower(strings.TrimSpace(*req.Status)))
	}
	if req.Tags != nil {
		updated.Tags = slices.Clone(*req.Tags)
	}
	if req.MaxBudgetMicros != nil {
		updated.MaxBudgetMicros = *req.MaxBudgetMicros
	}
	if req.BudgetResetPeriod != nil {
		updated.BudgetResetPeriod = strings.TrimSpace(*req.BudgetResetPeriod)
	}
	return updated
}

// DeleteDeployment deletes an authorized deployment and evicts its runtime state.
func (s *RoutingAdminService) DeleteDeployment(ctx context.Context, existing *domain.Deployment, targetOrgID string) error {
	if err := s.store.DeleteDeployment(ctx, existing.ID); err != nil {
		return TranslateStorageLookupError(err, errCodeDeploymentNotFound, errMsgDeploymentNotFound)
	}
	if s.depBudgetEvictor != nil {
		s.depBudgetEvictor.ForgetDeploymentPeriod(existing.ID)
	}
	if s.invalidator != nil {
		s.invalidator.InvalidateRoutingCaches(ctx, storage.InvalidationEvent{EntityType: "deployment", EntityID: existing.ID, OrgID: targetOrgID})
	}
	if s.onDeployDeleted != nil {
		s.onDeployDeleted(existing.ID)
	}
	if s.audit != nil {
		s.audit.AuditWithDiff(ctx, targetOrgID, "deployment.deleted", "deployment", existing.ID, map[string]any{
			"model_group_id":  existing.ModelGroupID,
			"global_model_id": existing.GlobalModelID,
		}, existing, nil)
	}
	return nil
}
