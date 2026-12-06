package controlplane

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/auth"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

// LifecycleStore is the narrow store interface for LifecycleService.
type LifecycleStore interface {
	GetOrganization(ctx context.Context, id string) (*domain.Organization, error)
	GetTeam(ctx context.Context, id string) (*domain.Team, error)
	UpdateTeam(ctx context.Context, team *domain.Team) error
	DeleteTeam(ctx context.Context, id string) error
	ListUsers(ctx context.Context, orgID string) ([]*domain.User, error)
	UpdateUser(ctx context.Context, user *domain.User) error
	DeleteUser(ctx context.Context, id string) error
	GetVirtualKeyByID(ctx context.Context, id string) (*domain.VirtualKey, error)
	ListVirtualKeys(ctx context.Context, orgID string) ([]*domain.VirtualKey, error)
}

// LifecycleAuthManager abstracts auth-service mutations and cache invalidations.
type LifecycleAuthManager interface {
	UpdateVirtualKey(ctx context.Context, vk *domain.VirtualKey) error
	RotateVirtualKeyWithGrace(ctx context.Context, keyID string, gracePeriod time.Duration) (*domain.VirtualKey, error)
	InvalidateTeam(ctx context.Context, teamID string)
	InvalidateOrg(ctx context.Context, orgID string)
	InvalidateUserKeys(ctx context.Context, orgID, userID string)
}

// SessionRevoker revokes operator sessions on user deactivation or role change.
type SessionRevoker interface {
	RevokeAllUserSessions(ctx context.Context, userID string) error
}

// LifecycleServiceDeps configures dependencies for LifecycleService.
type LifecycleServiceDeps struct {
	Store                  LifecycleStore
	UserLookup             storage.UserLookupRepository
	PMRepo                 storage.ProjectAndMembershipRepository
	PTURepo                storage.PTUShareRepository
	GovRepo                storage.KeyGovernanceRepository
	Auth                   LifecycleAuthManager
	Sessions               SessionRevoker
	Audit                  AuditRecorder
	ValidateTeamTargetUser func(ctx context.Context, op *domain.OperatorContext, orgID, userID string) error
}

// LifecycleService orchestrates team, user, and virtual-key updates, deletions, and rotations.
type LifecycleService struct {
	store                  LifecycleStore
	userLookup             storage.UserLookupRepository
	pmRepo                 storage.ProjectAndMembershipRepository
	ptuRepo                storage.PTUShareRepository
	govRepo                storage.KeyGovernanceRepository
	auth                   LifecycleAuthManager
	sessions               SessionRevoker
	audit                  AuditRecorder
	validateTeamTargetUser func(ctx context.Context, op *domain.OperatorContext, orgID, userID string) error
}

// NewLifecycleService constructs a LifecycleService backed by narrow store contracts.
func NewLifecycleService(deps LifecycleServiceDeps) *LifecycleService {
	return &LifecycleService{
		store:                  deps.Store,
		userLookup:             deps.UserLookup,
		pmRepo:                 deps.PMRepo,
		ptuRepo:                deps.PTURepo,
		govRepo:                deps.GovRepo,
		auth:                   deps.Auth,
		sessions:               deps.Sessions,
		audit:                  deps.Audit,
		validateTeamTargetUser: deps.ValidateTeamTargetUser,
	}
}

// Store returns the underlying LifecycleStore for dynamic test-double identity checks.
func (s *LifecycleService) Store() LifecycleStore { return s.store }

// LookupUserByID retrieves a user by ID using direct lookup or list fallback.
func (s *LifecycleService) LookupUserByID(ctx context.Context, userID string) (*domain.User, error) {
	if s.store == nil {
		return nil, storage.ErrNotFound
	}
	return lookupUserWithFallback(ctx, s.userLookup, s.store.ListUsers, userID)
}

// GetTeam retrieves a team by ID.
func (s *LifecycleService) GetTeam(ctx context.Context, teamID string) (*domain.Team, error) {
	return s.store.GetTeam(ctx, teamID)
}

// GetVirtualKeyByID retrieves a virtual key by ID.
func (s *LifecycleService) GetVirtualKeyByID(ctx context.Context, keyID string) (*domain.VirtualKey, error) {
	return s.store.GetVirtualKeyByID(ctx, keyID)
}

// IsVirtualKeyActive reports whether vk is active and unexpired at now.
func IsVirtualKeyActive(vk *domain.VirtualKey, now time.Time) bool {
	if vk == nil || !vk.IsActive {
		return false
	}
	if vk.ExpiresAt != nil && !now.Before(*vk.ExpiresAt) {
		return false
	}
	return true
}

// UpdateTeamInput defines partial updates to a team.
type UpdateTeamInput struct {
	OrgID                        *string                   `json:"org_id,omitempty"`
	Name                         *string                   `json:"name,omitempty"`
	MaxBudgetMicros              *int64                    `json:"max_budget_micros,omitempty"`
	SoftBudgetMicros             *int64                    `json:"soft_budget_micros,omitempty"`
	ThrottleOnBudgetExceeded     *bool                     `json:"throttle_on_budget_exceeded,omitempty"`
	BudgetFallbacks              map[string][]string       `json:"budget_fallbacks,omitempty"`
	BudgetResetPeriod            *domain.BudgetResetPeriod `json:"budget_reset_period,omitempty"`
	RPMLimit                     *int                      `json:"rpm_limit,omitempty"`
	TPMLimit                     *int                      `json:"tpm_limit,omitempty"`
	MCPRPMLimit                  *int                      `json:"mcp_rpm_limit,omitempty"`
	MaxConcurrentRequests        *int                      `json:"max_concurrent_requests,omitempty"`
	BatchEnqueuedTokenLimit      *int64                    `json:"batch_enqueued_token_limit,omitempty"`
	MaxIterations                *int                      `json:"max_iterations,omitempty"`
	MaxBudgetPerSessionMicros    *int64                    `json:"max_budget_per_session_micros,omitempty"`
	AllowedModels                OptionalStringSlice       `json:"allowed_models"`
	AllowedDeployments           OptionalStringSlice       `json:"allowed_deployments"`
	AllowedMCPServers            OptionalStringSlice       `json:"allowed_mcp_servers"`
	AllowedMCPTools              OptionalStringSlice       `json:"allowed_mcp_tools"`
	AllowedMCPToolsets           OptionalStringSlice       `json:"allowed_mcp_toolsets"`
	AllowedA2AAgents             OptionalStringSlice       `json:"allowed_a2a_agents"`
	AllowedClientApps            OptionalStringSlice       `json:"allowed_client_apps"`
	MinPriorityRank              *int                      `json:"min_priority_rank,omitempty"`
	AllowedRoutingTags           OptionalStringSlice       `json:"allowed_routing_tags"`
	EnforceGuaranteedThroughput  *bool                     `json:"enforce_guaranteed_throughput,omitempty"`
	DefaultMemberMaxBudgetMicros *int64                    `json:"default_member_max_budget_micros,omitempty"`
	DefaultMemberRPMLimit        *int                      `json:"default_member_rpm_limit,omitempty"`
	DefaultMemberTPMLimit        *int                      `json:"default_member_tpm_limit,omitempty"`
	DefaultMemberAllowedModels   OptionalStringSlice       `json:"default_member_allowed_models"`
	TeamMemberPermissions        OptionalStringSlice       `json:"team_member_permissions"`
	IsActive                     *bool                     `json:"is_active,omitempty"`
}

// UpdateTeam validates and applies partial updates to an authorized team.
func (s *LifecycleService) UpdateTeam(ctx context.Context, op *domain.OperatorContext, existing *domain.Team, req *UpdateTeamInput) (*domain.Team, error) {
	updated := *existing
	if err := s.applyTeamBudgetsAndName(ctx, op, existing, req, &updated); err != nil {
		return nil, err
	}
	if err := applyTeamRateAndMemberLimits(req, &updated); err != nil {
		return nil, err
	}
	applyTeamAllowlistsAndFlags(req, &updated)
	if err := s.store.UpdateTeam(ctx, &updated); err != nil {
		return nil, err
	}
	if s.auth != nil {
		s.auth.InvalidateTeam(ctx, updated.ID)
	}
	if s.audit != nil {
		s.audit.AuditWithDiff(ctx, updated.OrgID, "team.updated", "team", updated.ID, map[string]any{
			fieldName:           updated.Name,
			"max_budget_micros": updated.MaxBudgetMicros,
			"min_priority_rank": updated.MinPriorityRank,
			fieldIsActive:       updated.IsActive,
		}, existing, &updated)
	}
	return &updated, nil
}

func (s *LifecycleService) applyTeamBudgetsAndName(ctx context.Context, op *domain.OperatorContext, existing *domain.Team, req *UpdateTeamInput, updated *domain.Team) error {
	if req.Name != nil {
		name := strings.TrimSpace(*req.Name)
		if name == "" {
			return &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: "invalid_team_name", Message: "Team name cannot be empty"}
		}
		updated.Name = name
	}
	if strings.TrimSpace(updated.Name) == "" {
		return &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: "invalid_team_name", Message: "Team name is required"}
	}
	if req.MaxBudgetMicros != nil {
		if err := assignNonNegativeInt64(req.MaxBudgetMicros, "invalid_budget", "max_budget_micros cannot be negative", &updated.MaxBudgetMicros); err != nil {
			return err
		}
		if err := CheckSelfServeBudgetPolicy(ctx, s.store, op, existing.OrgID, "", existing.MaxBudgetMicros, *req.MaxBudgetMicros); err != nil {
			return err
		}
	}
	if err := applySoftBudgetPatch(req.SoftBudgetMicros, req.ThrottleOnBudgetExceeded, req.BudgetFallbacks, &updated.SoftBudgetMicros, &updated.ThrottleOnBudgetExceeded, &updated.BudgetFallbacks); err != nil {
		return err
	}
	if req.BudgetResetPeriod != nil && *req.BudgetResetPeriod != "" {
		updated.BudgetResetPeriod = *req.BudgetResetPeriod
	}
	return nil
}

func applyTeamRateAndMemberLimits(req *UpdateTeamInput, updated *domain.Team) error {
	for _, err := range []error{
		assignNonNegativeInt(req.RPMLimit, "invalid_rpm_limit", "rpm_limit cannot be negative", &updated.RPMLimit),
		assignNonNegativeInt(req.TPMLimit, "invalid_tpm_limit", "tpm_limit cannot be negative", &updated.TPMLimit),
		assignNonNegativeInt(req.MaxConcurrentRequests, "invalid_concurrency_limit", "max_concurrent_requests cannot be negative", &updated.MaxConcurrentRequests),
		assignNonNegativeInt64(req.BatchEnqueuedTokenLimit, "invalid_batch_enqueued_token_limit", "batch_enqueued_token_limit cannot be negative", &updated.BatchEnqueuedTokenLimit),
		assignNonNegativeInt(req.MCPRPMLimit, "invalid_mcp_rpm_limit", "mcp_rpm_limit cannot be negative", &updated.MCPRPMLimit),
		assignNonNegativeInt(req.MaxIterations, "invalid_max_iterations", "max_iterations cannot be negative", &updated.MaxIterations),
		assignNonNegativeInt64(req.MaxBudgetPerSessionMicros, "invalid_session_budget", "max_budget_per_session_micros cannot be negative", &updated.MaxBudgetPerSessionMicros),
		assignNonNegativeInt(req.MinPriorityRank, "invalid_min_priority_rank", "min_priority_rank cannot be negative", &updated.MinPriorityRank),
		assignNonNegativeInt64(req.DefaultMemberMaxBudgetMicros, "invalid_budget", "default_member_max_budget_micros cannot be negative", &updated.DefaultMemberMaxBudgetMicros),
		assignNonNegativeInt(req.DefaultMemberRPMLimit, "invalid_rpm_limit", "default_member_rpm_limit cannot be negative", &updated.DefaultMemberRPMLimit),
		assignNonNegativeInt(req.DefaultMemberTPMLimit, "invalid_tpm_limit", "default_member_tpm_limit cannot be negative", &updated.DefaultMemberTPMLimit),
	} {
		if err != nil {
			return err
		}
	}
	return ValidateThrottleRequiresRateLimit(updated.ThrottleOnBudgetExceeded, updated.RPMLimit, updated.TPMLimit)
}

func applyTeamAllowlistsAndFlags(req *UpdateTeamInput, updated *domain.Team) {
	if req.AllowedModels.Set {
		updated.AllowedModels = req.AllowedModels.Value
	}
	if req.AllowedDeployments.Set {
		updated.AllowedDeployments = req.AllowedDeployments.Value
	}
	if req.AllowedMCPServers.Set {
		updated.AllowedMCPServers = req.AllowedMCPServers.Value
	}
	if req.AllowedMCPTools.Set {
		updated.AllowedMCPTools = req.AllowedMCPTools.Value
	}
	if req.AllowedMCPToolsets.Set {
		updated.AllowedMCPToolsets = req.AllowedMCPToolsets.Value
	}
	if req.AllowedA2AAgents.Set {
		updated.AllowedA2AAgents = req.AllowedA2AAgents.Value
	}
	if req.AllowedClientApps.Set {
		updated.AllowedClientApps = req.AllowedClientApps.Value
	}
	if req.AllowedRoutingTags.Set {
		updated.AllowedRoutingTags = NormalizeRoutingTags(req.AllowedRoutingTags.Value)
	}
	if req.EnforceGuaranteedThroughput != nil {
		updated.EnforceGuaranteedThroughput = *req.EnforceGuaranteedThroughput
	}
	if req.DefaultMemberAllowedModels.Set {
		updated.DefaultMemberAllowedModels = req.DefaultMemberAllowedModels.Value
	}
	if req.TeamMemberPermissions.Set {
		updated.TeamMemberPermissions = req.TeamMemberPermissions.Value
	}
	if req.IsActive != nil {
		updated.IsActive = *req.IsActive
	}
}

// DeleteTeam ensures no active keys or PTU shares depend on team, then deletes it.
func (s *LifecycleService) DeleteTeam(ctx context.Context, existing *domain.Team) error {
	keys, err := s.store.ListVirtualKeys(ctx, existing.OrgID)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	for _, vk := range keys {
		if vk != nil && vk.TeamID == existing.ID && IsVirtualKeyActive(vk, now) {
			return &domain.GatewayError{
				StatusCode: http.StatusConflict,
				Type:       domain.ErrorTypeInvalidRequest,
				Code:       "team_has_active_keys",
				Message:    "Cannot delete team while it still has active virtual keys; revoke or reassign active keys first",
			}
		}
	}
	if s.ptuRepo != nil {
		hasPTU, err := s.ptuRepo.HasTeamPTUShares(ctx, existing.ID)
		if err != nil {
			return err
		}
		if hasPTU {
			return errTeamHasActivePTUShares()
		}
	}
	if err := s.store.DeleteTeam(ctx, existing.ID); err != nil {
		if errors.Is(err, storage.ErrTeamHasActivePTUShares) {
			return errTeamHasActivePTUShares()
		}
		return err
	}
	if s.auth != nil {
		s.auth.InvalidateTeam(ctx, existing.ID)
	}
	if s.audit != nil {
		s.audit.AuditWithDiff(ctx, existing.OrgID, "team.deleted", "team", existing.ID, map[string]any{fieldName: existing.Name}, existing, nil)
	}
	return nil
}

func errTeamHasActivePTUShares() *domain.GatewayError {
	return &domain.GatewayError{
		StatusCode: http.StatusConflict,
		Type:       domain.ErrorTypeInvalidRequest,
		Code:       "team_has_active_ptu_shares",
		Message:    "Cannot delete team while it has active deployment PTU shares; delete or reassign PTU shares first",
	}
}

// UpdateUserInput defines partial updates to a user.
type UpdateUserInput struct {
	OrgID                    *string                   `json:"org_id,omitempty"`
	TeamID                   *string                   `json:"team_id,omitempty"`
	Email                    *string                   `json:"email,omitempty"`
	Name                     *string                   `json:"name,omitempty"`
	Role                     *domain.Role              `json:"role,omitempty"`
	OIDCIssuer               *string                   `json:"oidc_issuer,omitempty"`
	OIDCSubject              *string                   `json:"oidc_subject,omitempty"`
	SCIMExternalID           *string                   `json:"scim_external_id,omitempty"`
	SCIMActive               *bool                     `json:"scim_active,omitempty"`
	MaxBudgetMicros          *int64                    `json:"max_budget_micros,omitempty"`
	SoftBudgetMicros         *int64                    `json:"soft_budget_micros,omitempty"`
	ThrottleOnBudgetExceeded *bool                     `json:"throttle_on_budget_exceeded,omitempty"`
	BudgetFallbacks          map[string][]string       `json:"budget_fallbacks,omitempty"`
	BudgetResetPeriod        *domain.BudgetResetPeriod `json:"budget_reset_period,omitempty"`
	RPMLimit                 *int                      `json:"rpm_limit,omitempty"`
	TPMLimit                 *int                      `json:"tpm_limit,omitempty"`
	MaxConcurrentRequests    *int                      `json:"max_concurrent_requests,omitempty"`
	BatchEnqueuedTokenLimit  *int64                    `json:"batch_enqueued_token_limit,omitempty"`
	IsActive                 *bool                     `json:"is_active,omitempty"`
}

// UpdateUser validates role/team/budget rules, updates the user, and revokes sessions when security attributes change.
func (s *LifecycleService) UpdateUser(ctx context.Context, op *domain.OperatorContext, existing *domain.User, req *UpdateUserInput) (*domain.User, error) {
	if gwErr := ValidateOperatorCanMutateTargetRole(op, existing.Role, "user"); gwErr != nil {
		return nil, gwErr
	}
	updated := *existing
	if err := s.applyUserIdentityPatch(ctx, op, existing, req, &updated); err != nil {
		return nil, err
	}
	if err := s.applyUserLimitsPatch(ctx, op, existing, req, &updated); err != nil {
		return nil, err
	}
	if req.IsActive != nil {
		updated.IsActive = *req.IsActive
	}
	if err := s.store.UpdateUser(ctx, &updated); err != nil {
		return nil, conflictGatewayError(err, "user_already_exists", "A user with the specified email or identity already exists")
	}
	s.invalidateUserCachesAndSessions(ctx, existing, &updated)
	if s.audit != nil {
		s.audit.AuditWithDiff(ctx, updated.OrgID, "user.updated", "user", updated.ID, map[string]any{
			"email":            updated.Email,
			"role":             updated.Role,
			fieldTeamID:        updated.TeamID,
			"scim_external_id": updated.SCIMExternalID,
			"scim_active":      updated.SCIMActive,
			fieldIsActive:      updated.IsActive,
		}, existing, updated)
	}
	return &updated, nil
}

func (s *LifecycleService) applyUserIdentityPatch(ctx context.Context, op *domain.OperatorContext, existing *domain.User, req *UpdateUserInput, updated *domain.User) error {
	if req.Email != nil {
		email := strings.TrimSpace(*req.Email)
		if email == "" {
			return &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: "invalid_user_email", Message: "User email cannot be empty"}
		}
		updated.Email = email
	}
	if strings.TrimSpace(updated.Email) == "" {
		return &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: "invalid_user_email", Message: "User email is required"}
	}
	if req.Name != nil {
		updated.Name = strings.TrimSpace(*req.Name)
	}
	if err := s.applyUserTeamPatch(ctx, existing, req.TeamID, updated); err != nil {
		return err
	}
	if req.Role != nil && *req.Role != "" {
		if *req.Role == domain.RolePlatformAdmin && (op == nil || op.Role != domain.OperatorRolePlatformAdmin) {
			return &domain.GatewayError{StatusCode: http.StatusForbidden, Type: domain.ErrorTypePermission, Code: errCodePlatformAdminRequired, Message: "Only platform_admin can assign platform_admin role"}
		}
		updated.Role = *req.Role
	}
	applyUserExternalIDPatch(req, updated)
	return nil
}

func (s *LifecycleService) applyUserTeamPatch(ctx context.Context, existing *domain.User, teamIDPtr *string, updated *domain.User) error {
	if teamIDPtr == nil {
		return nil
	}
	teamID := strings.TrimSpace(*teamIDPtr)
	if teamID != "" {
		team, err := s.store.GetTeam(ctx, teamID)
		if err != nil || team == nil {
			return &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: "team_not_found", Message: "Specified team was not found"}
		}
		if team.OrgID != existing.OrgID {
			return &domain.GatewayError{StatusCode: http.StatusForbidden, Type: domain.ErrorTypePermission, Code: "cross_org_team_assignment", Message: "Specified team does not belong to user's organization"}
		}
	}
	updated.TeamID = teamID
	return nil
}

func applyUserExternalIDPatch(req *UpdateUserInput, updated *domain.User) {
	if req.OIDCIssuer != nil {
		updated.OIDCIssuer = strings.TrimSpace(*req.OIDCIssuer)
	}
	if req.OIDCSubject != nil {
		updated.OIDCSubject = strings.TrimSpace(*req.OIDCSubject)
	}
	if req.SCIMExternalID != nil {
		updated.SCIMExternalID = strings.TrimSpace(*req.SCIMExternalID)
	}
	if req.SCIMActive != nil {
		updated.SCIMActive = *req.SCIMActive
	}
}

func (s *LifecycleService) applyUserLimitsPatch(ctx context.Context, op *domain.OperatorContext, existing *domain.User, req *UpdateUserInput, updated *domain.User) error {
	if req.MaxBudgetMicros != nil {
		if err := assignNonNegativeInt64(req.MaxBudgetMicros, "invalid_budget", "max_budget_micros cannot be negative", &updated.MaxBudgetMicros); err != nil {
			return err
		}
		if err := CheckSelfServeBudgetPolicy(ctx, s.store, op, existing.OrgID, updated.TeamID, existing.MaxBudgetMicros, *req.MaxBudgetMicros); err != nil {
			return err
		}
	}
	if err := applySoftBudgetPatch(req.SoftBudgetMicros, req.ThrottleOnBudgetExceeded, req.BudgetFallbacks, &updated.SoftBudgetMicros, &updated.ThrottleOnBudgetExceeded, &updated.BudgetFallbacks); err != nil {
		return err
	}
	if req.BudgetResetPeriod != nil && *req.BudgetResetPeriod != "" {
		updated.BudgetResetPeriod = *req.BudgetResetPeriod
	}
	for _, err := range []error{
		assignNonNegativeInt(req.RPMLimit, "invalid_rpm_limit", "rpm_limit cannot be negative", &updated.RPMLimit),
		assignNonNegativeInt(req.TPMLimit, "invalid_tpm_limit", "tpm_limit cannot be negative", &updated.TPMLimit),
		assignNonNegativeInt(req.MaxConcurrentRequests, "invalid_concurrency_limit", "max_concurrent_requests cannot be negative", &updated.MaxConcurrentRequests),
		assignNonNegativeInt64(req.BatchEnqueuedTokenLimit, "invalid_batch_enqueued_token_limit", "batch_enqueued_token_limit cannot be negative", &updated.BatchEnqueuedTokenLimit),
	} {
		if err != nil {
			return err
		}
	}
	return ValidateThrottleRequiresRateLimit(updated.ThrottleOnBudgetExceeded, updated.RPMLimit, updated.TPMLimit)
}

func (s *LifecycleService) invalidateUserCachesAndSessions(ctx context.Context, existing, updated *domain.User) {
	if s.auth != nil {
		if !updated.IsActive || !updated.SCIMActive {
			s.auth.InvalidateUserKeys(ctx, updated.OrgID, updated.ID)
		} else {
			s.auth.InvalidateOrg(ctx, updated.OrgID)
		}
	}
	securityChanged := !updated.IsActive || !updated.SCIMActive ||
		updated.Role != existing.Role || updated.OrgID != existing.OrgID ||
		updated.OIDCIssuer != existing.OIDCIssuer || updated.OIDCSubject != existing.OIDCSubject
	if s.sessions != nil && securityChanged {
		_ = s.sessions.RevokeAllUserSessions(ctx, updated.ID)
	}
}

// DeleteUser verifies no active keys belong to user, then deletes the user and revokes sessions.
func (s *LifecycleService) DeleteUser(ctx context.Context, op *domain.OperatorContext, existing *domain.User) error {
	if gwErr := ValidateOperatorCanMutateTargetRole(op, existing.Role, "user"); gwErr != nil {
		return gwErr
	}
	keys, err := s.store.ListVirtualKeys(ctx, existing.OrgID)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	for _, vk := range keys {
		if vk != nil && vk.UserID == existing.ID && IsVirtualKeyActive(vk, now) {
			return &domain.GatewayError{
				StatusCode: http.StatusConflict,
				Type:       domain.ErrorTypeInvalidRequest,
				Code:       "user_has_active_keys",
				Message:    "Cannot delete user while they still have active virtual keys; revoke or reassign active keys first",
			}
		}
	}
	if err := s.store.DeleteUser(ctx, existing.ID); err != nil {
		return err
	}
	if s.auth != nil {
		s.auth.InvalidateOrg(ctx, existing.OrgID)
	}
	if s.sessions != nil {
		_ = s.sessions.RevokeAllUserSessions(ctx, existing.ID)
	}
	if s.audit != nil {
		s.audit.AuditWithDiff(ctx, existing.OrgID, "user.deleted", "user", existing.ID, map[string]any{"email": existing.Email}, existing, nil)
	}
	return nil
}

// UpdateKeyInput defines tri-state partial updates to a virtual key.
type UpdateKeyInput struct {
	OrgID                     *string                   `json:"org_id,omitempty"`
	Name                      *string                   `json:"name,omitempty"`
	TeamID                    *string                   `json:"team_id,omitempty"`
	ProjectID                 *string                   `json:"project_id,omitempty"`
	UserID                    *string                   `json:"user_id,omitempty"`
	Role                      *domain.Role              `json:"role,omitempty"`
	KeyType                   *domain.KeyType           `json:"key_type,omitempty"`
	AllowedModels             OptionalStringSlice       `json:"allowed_models"`
	AllowedDeployments        OptionalStringSlice       `json:"allowed_deployments"`
	AllowedEndpoints          OptionalStringSlice       `json:"allowed_endpoints"`
	AllowedMCPServers         OptionalStringSlice       `json:"allowed_mcp_servers"`
	AllowedMCPTools           OptionalStringSlice       `json:"allowed_mcp_tools"`
	AllowedMCPToolsets        OptionalStringSlice       `json:"allowed_mcp_toolsets"`
	AllowedA2AAgents          OptionalStringSlice       `json:"allowed_a2a_agents"`
	AllowedClientApps         OptionalStringSlice       `json:"allowed_client_apps"`
	MaxBudgetMicros           *int64                    `json:"max_budget_micros,omitempty"`
	SoftBudgetMicros          *int64                    `json:"soft_budget_micros,omitempty"`
	ThrottleOnBudgetExceeded  *bool                     `json:"throttle_on_budget_exceeded,omitempty"`
	BudgetFallbacks           map[string][]string       `json:"budget_fallbacks,omitempty"`
	BudgetResetPeriod         *domain.BudgetResetPeriod `json:"budget_reset_period,omitempty"`
	RPMLimit                  *int                      `json:"rpm_limit,omitempty"`
	TPMLimit                  *int                      `json:"tpm_limit,omitempty"`
	MCPRPMLimit               *int                      `json:"mcp_rpm_limit,omitempty"`
	MaxConcurrentRequests     *int                      `json:"max_concurrent_requests,omitempty"`
	BatchEnqueuedTokenLimit   *int64                    `json:"batch_enqueued_token_limit,omitempty"`
	MaxIterations             *int                      `json:"max_iterations,omitempty"`
	MaxBudgetPerSessionMicros *int64                    `json:"max_budget_per_session_micros,omitempty"`
	RotationIntervalSec       *int64                    `json:"rotation_interval_sec,omitempty"`
	KeyRotationAt             *time.Time                `json:"key_rotation_at,omitempty"`
	ExpiresAt                 *time.Time                `json:"expires_at,omitempty"`
	CanImpersonate            *bool                     `json:"can_impersonate,omitempty"`
	IsActive                  *bool                     `json:"is_active,omitempty"`
	Tags                      OptionalStringSlice       `json:"tags"`
	MinPriorityRank           *int                      `json:"min_priority_rank,omitempty"`
	AllowedRoutingTags        OptionalStringSlice       `json:"allowed_routing_tags"`
	Metadata                  map[string]string         `json:"metadata,omitempty"`
}

// UpdateKey validates scope, presets, budgets, and throughput ceilings, then updates an authorized virtual key.
func (s *LifecycleService) UpdateKey(ctx context.Context, op *domain.OperatorContext, existing *domain.VirtualKey, req *UpdateKeyInput) (*domain.VirtualKey, error) {
	if gwErr := ValidateOperatorCanMutateTargetRole(op, existing.Role, "virtual key"); gwErr != nil {
		return nil, gwErr
	}
	updated := *existing
	if err := s.applyKeyScopePatch(ctx, op, existing, req, &updated); err != nil {
		return nil, err
	}
	if err := applyKeyAllowlistsAndPreset(op, existing, req, &updated); err != nil {
		return nil, err
	}
	if err := s.applyKeyLimitsAndLifecycle(ctx, op, existing, req, &updated); err != nil {
		return nil, err
	}
	if err := CheckGuaranteedThroughput(ctx, s.store, s.govRepo, updated.OrgID, updated.TeamID, updated.ID, updated.RPMLimit, updated.TPMLimit); err != nil {
		return nil, err
	}
	if err := s.auth.UpdateVirtualKey(ctx, &updated); err != nil {
		if gwErr, ok := errors.AsType[*domain.GatewayError](err); ok {
			return nil, gwErr
		}
		return nil, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Message: err.Error()}
	}
	saved, err := s.store.GetVirtualKeyByID(ctx, existing.ID)
	if err != nil || saved == nil {
		saved = &updated
	}
	if s.audit != nil {
		s.audit.AuditWithDiff(ctx, saved.OrgID, "virtual_key.updated", "virtual_key", saved.ID, map[string]any{
			fieldName:               saved.Name,
			fieldTeamID:             saved.TeamID,
			"project_id":            saved.ProjectID,
			fieldUserID:             saved.UserID,
			"key_type":              saved.KeyType,
			"rotation_interval_sec": saved.RotationIntervalSec,
			"max_budget_micros":     saved.MaxBudgetMicros,
			"rpm_limit":             saved.RPMLimit,
			"tpm_limit":             saved.TPMLimit,
			"can_impersonate":       saved.CanImpersonate,
			"min_priority_rank":     saved.MinPriorityRank,
			fieldIsActive:           saved.IsActive,
		}, existing, saved)
	}
	return saved, nil
}

func (s *LifecycleService) applyKeyScopePatch(ctx context.Context, op *domain.OperatorContext, existing *domain.VirtualKey, req *UpdateKeyInput, updated *domain.VirtualKey) error {
	if req.Name != nil {
		name := strings.TrimSpace(*req.Name)
		if name == "" {
			return &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: "invalid_key_name", Message: "Virtual key name cannot be empty"}
		}
		updated.Name = name
	}
	if req.TeamID != nil {
		newTeamID := strings.TrimSpace(*req.TeamID)
		if op != nil && op.Role == domain.OperatorRoleTeamAdmin && newTeamID != op.TeamID {
			return &domain.GatewayError{StatusCode: http.StatusForbidden, Type: domain.ErrorTypePermission, Code: errCodeCrossTeamAccessDenied, Message: "team_admin cannot reassign a virtual key outside their own team"}
		}
		updated.TeamID = newTeamID
	}
	if err := s.applyKeyProjectPatch(ctx, op, existing, req.ProjectID, updated); err != nil {
		return err
	}
	return s.applyKeyUserAndRolePatch(ctx, op, existing, req, updated)
}

func (s *LifecycleService) applyKeyProjectPatch(ctx context.Context, op *domain.OperatorContext, existing *domain.VirtualKey, projectIDPtr *string, updated *domain.VirtualKey) error {
	if projectIDPtr == nil {
		return nil
	}
	newProjectID := strings.TrimSpace(*projectIDPtr)
	if newProjectID == "" {
		updated.ProjectID = ""
		return nil
	}
	if s.pmRepo == nil {
		return errProjectsUnsupported()
	}
	proj, pErr := s.pmRepo.GetProject(ctx, newProjectID)
	if pErr != nil || proj == nil {
		return &domain.GatewayError{StatusCode: http.StatusNotFound, Type: domain.ErrorTypeNotFound, Code: "project_not_found", Message: "Project not found"}
	}
	if proj.OrgID != existing.OrgID {
		return &domain.GatewayError{StatusCode: http.StatusForbidden, Type: domain.ErrorTypePermission, Code: errCodeCrossOrgAccessDenied, Message: "Project does not belong to the virtual key's organization"}
	}
	if op != nil && op.Role == domain.OperatorRoleTeamAdmin && proj.TeamID != op.TeamID {
		return &domain.GatewayError{StatusCode: http.StatusForbidden, Type: domain.ErrorTypePermission, Code: errCodeCrossTeamAccessDenied, Message: "team_admin cannot bind a virtual key to a project outside their own team"}
	}
	if updated.TeamID == "" {
		updated.TeamID = proj.TeamID
	} else if proj.TeamID != updated.TeamID {
		return &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: "project_team_mismatch", Message: "Project does not belong to the virtual key's team"}
	}
	updated.ProjectID = newProjectID
	return nil
}

func (s *LifecycleService) applyKeyUserAndRolePatch(ctx context.Context, op *domain.OperatorContext, existing *domain.VirtualKey, req *UpdateKeyInput, updated *domain.VirtualKey) error {
	if req.UserID != nil {
		newUserID := strings.TrimSpace(*req.UserID)
		effectiveKeyType := auth.NormalizeKeyType(updated.KeyType)
		if req.KeyType != nil {
			effectiveKeyType = auth.NormalizeKeyType(*req.KeyType)
		}
		if effectiveKeyType == domain.KeyTypeServiceAccount && req.KeyType == nil && newUserID != "" {
			return &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: "invalid_service_account_user", Message: "service_account virtual keys cannot be attributed to a user_id"}
		}
		if s.validateTeamTargetUser != nil {
			if err := s.validateTeamTargetUser(ctx, op, existing.OrgID, newUserID); err != nil {
				return err
			}
		}
		updated.UserID = newUserID
	}
	if req.Role != nil && *req.Role != "" {
		if *req.Role == domain.RolePlatformAdmin && (op == nil || op.Role != domain.OperatorRolePlatformAdmin) {
			return &domain.GatewayError{StatusCode: http.StatusForbidden, Type: domain.ErrorTypePermission, Code: errCodePlatformAdminRequired, Message: "Only platform_admin can assign platform_admin role to virtual keys"}
		}
		if op != nil && op.Role == domain.OperatorRoleTeamAdmin && IsPrivilegedOrgOrPlatformRole(*req.Role) {
			return &domain.GatewayError{StatusCode: http.StatusForbidden, Type: domain.ErrorTypePermission, Code: errCodeInsufficientPerms, Message: "team_admin cannot assign organization-wide or platform roles to virtual keys"}
		}
		updated.Role = *req.Role
	}
	return nil
}

func applyKeyAllowlistsAndPreset(op *domain.OperatorContext, existing *domain.VirtualKey, req *UpdateKeyInput, updated *domain.VirtualKey) error {
	if req.AllowedModels.Set {
		updated.AllowedModels = req.AllowedModels.Value
	}
	if req.AllowedDeployments.Set {
		updated.AllowedDeployments = req.AllowedDeployments.Value
	}
	if req.AllowedEndpoints.Set {
		if op != nil && op.Role == domain.OperatorRoleTeamAdmin && HasDisallowedTeamAdminEndpoint(req.AllowedEndpoints.Value) {
			return &domain.GatewayError{StatusCode: http.StatusForbidden, Type: domain.ErrorTypePermission, Code: errCodeInsufficientPerms, Message: "team_admin cannot configure wildcard, /admin, or /scim allowed_endpoints"}
		}
		updated.AllowedEndpoints = req.AllowedEndpoints.Value
	}
	if req.AllowedMCPServers.Set {
		updated.AllowedMCPServers = req.AllowedMCPServers.Value
	}
	if req.AllowedMCPTools.Set {
		updated.AllowedMCPTools = req.AllowedMCPTools.Value
	}
	if req.AllowedMCPToolsets.Set {
		updated.AllowedMCPToolsets = req.AllowedMCPToolsets.Value
	}
	if req.AllowedA2AAgents.Set {
		updated.AllowedA2AAgents = req.AllowedA2AAgents.Value
	}
	if req.AllowedClientApps.Set {
		updated.AllowedClientApps = req.AllowedClientApps.Value
	}
	return applyKeyTypePresetPatch(op, existing, req, updated)
}

func applyKeyTypePresetPatch(op *domain.OperatorContext, existing *domain.VirtualKey, req *UpdateKeyInput, updated *domain.VirtualKey) error {
	if req.KeyType == nil {
		return nil
	}
	if !auth.IsValidKeyType(*req.KeyType) {
		return &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: "invalid_key_type", Message: "Unsupported key_type preset"}
	}
	kt := auth.NormalizeKeyType(*req.KeyType)
	existingKT := auth.NormalizeKeyType(existing.KeyType)
	candidate := *updated
	candidate.KeyType = kt
	if !req.AllowedEndpoints.Set && kt != existingKT {
		if kt == domain.KeyTypeDefault {
			if op != nil && op.Role == domain.OperatorRoleTeamAdmin {
				candidate.AllowedEndpoints = append([]string(nil), domain.DefaultAllowedEndpoints...)
			} else {
				candidate.AllowedEndpoints = []string{"*"}
			}
		} else {
			candidate.AllowedEndpoints = nil
		}
	}
	if kt != existingKT || req.AllowedEndpoints.Set || req.Role != nil {
		auth.ApplyKeyTypePreset(&candidate)
	}
	if candidate.Role == domain.RolePlatformAdmin && (op == nil || op.Role != domain.OperatorRolePlatformAdmin) {
		return &domain.GatewayError{StatusCode: http.StatusForbidden, Type: domain.ErrorTypePermission, Code: errCodePlatformAdminRequired, Message: "Only platform_admin can assign platform_admin role to virtual keys"}
	}
	if op != nil && op.Role == domain.OperatorRoleTeamAdmin {
		if IsPrivilegedOrgOrPlatformRole(candidate.Role) {
			return &domain.GatewayError{StatusCode: http.StatusForbidden, Type: domain.ErrorTypePermission, Code: errCodeInsufficientPerms, Message: "team_admin cannot convert virtual keys to organization-wide or platform roles via presets"}
		}
		if HasDisallowedTeamAdminEndpoint(candidate.AllowedEndpoints) {
			return &domain.GatewayError{StatusCode: http.StatusForbidden, Type: domain.ErrorTypePermission, Code: errCodeInsufficientPerms, Message: "team_admin cannot configure wildcard, /admin, or /scim allowed_endpoints via presets"}
		}
	}
	*updated = candidate
	return nil
}

func (s *LifecycleService) applyKeyLimitsAndLifecycle(ctx context.Context, op *domain.OperatorContext, existing *domain.VirtualKey, req *UpdateKeyInput, updated *domain.VirtualKey) error {
	if req.MaxBudgetMicros != nil {
		if err := assignNonNegativeInt64(req.MaxBudgetMicros, "invalid_budget", "max_budget_micros cannot be negative", &updated.MaxBudgetMicros); err != nil {
			return err
		}
		if err := CheckSelfServeBudgetPolicy(ctx, s.store, op, existing.OrgID, updated.TeamID, existing.MaxBudgetMicros, *req.MaxBudgetMicros); err != nil {
			return err
		}
	}
	if err := applySoftBudgetPatch(req.SoftBudgetMicros, req.ThrottleOnBudgetExceeded, req.BudgetFallbacks, &updated.SoftBudgetMicros, &updated.ThrottleOnBudgetExceeded, &updated.BudgetFallbacks); err != nil {
		return err
	}
	if req.BudgetResetPeriod != nil && *req.BudgetResetPeriod != "" {
		updated.BudgetResetPeriod = *req.BudgetResetPeriod
	}
	for _, err := range []error{
		assignNonNegativeInt(req.RPMLimit, "invalid_rpm_limit", "rpm_limit cannot be negative", &updated.RPMLimit),
		assignNonNegativeInt(req.TPMLimit, "invalid_tpm_limit", "tpm_limit cannot be negative", &updated.TPMLimit),
		assignNonNegativeInt(req.MaxConcurrentRequests, "invalid_concurrency_limit", "max_concurrent_requests cannot be negative", &updated.MaxConcurrentRequests),
		assignNonNegativeInt64(req.BatchEnqueuedTokenLimit, "invalid_batch_enqueued_token_limit", "batch_enqueued_token_limit cannot be negative", &updated.BatchEnqueuedTokenLimit),
		assignNonNegativeInt(req.MCPRPMLimit, "invalid_mcp_rpm_limit", "mcp_rpm_limit cannot be negative", &updated.MCPRPMLimit),
		assignNonNegativeInt(req.MaxIterations, "invalid_max_iterations", "max_iterations cannot be negative", &updated.MaxIterations),
		assignNonNegativeInt64(req.MaxBudgetPerSessionMicros, "invalid_session_budget", "max_budget_per_session_micros cannot be negative", &updated.MaxBudgetPerSessionMicros),
		assignNonNegativeInt(req.MinPriorityRank, "invalid_min_priority_rank", "min_priority_rank cannot be negative", &updated.MinPriorityRank),
		assignNonNegativeInt64(req.RotationIntervalSec, "invalid_rotation_interval", "rotation_interval_sec cannot be negative", &updated.RotationIntervalSec),
	} {
		if err != nil {
			return err
		}
	}
	if err := ValidateThrottleRequiresRateLimit(updated.ThrottleOnBudgetExceeded, updated.RPMLimit, updated.TPMLimit); err != nil {
		return err
	}
	return applyKeyRotationAndActivation(op, existing, req, updated)
}

func applyKeyRotationAndActivation(op *domain.OperatorContext, existing *domain.VirtualKey, req *UpdateKeyInput, updated *domain.VirtualKey) error {
	if req.Tags.Set {
		updated.Tags = req.Tags.Value
	}
	if req.AllowedRoutingTags.Set {
		updated.AllowedRoutingTags = NormalizeRoutingTags(req.AllowedRoutingTags.Value)
	}
	if req.RotationIntervalSec != nil {
		if *req.RotationIntervalSec == 0 {
			updated.KeyRotationAt = nil
		} else if req.KeyRotationAt == nil && (updated.KeyRotationAt == nil || existing.RotationIntervalSec != *req.RotationIntervalSec) {
			nextRot := time.Now().UTC().Add(time.Duration(*req.RotationIntervalSec) * time.Second)
			updated.KeyRotationAt = &nextRot
		}
	}
	if req.KeyRotationAt != nil {
		rotAt := req.KeyRotationAt.UTC()
		updated.KeyRotationAt = &rotAt
	}
	if req.ExpiresAt != nil {
		updated.ExpiresAt = req.ExpiresAt
	}
	if req.CanImpersonate != nil {
		if *req.CanImpersonate && op != nil && op.Role == domain.OperatorRoleTeamAdmin {
			return &domain.GatewayError{StatusCode: http.StatusForbidden, Type: domain.ErrorTypePermission, Code: errCodeInsufficientPerms, Message: "team_admin cannot enable can_impersonate on virtual keys"}
		}
		updated.CanImpersonate = *req.CanImpersonate
	}
	if err := applyKeyActiveState(op, req.IsActive, updated); err != nil {
		return err
	}
	if req.Metadata != nil {
		updated.Metadata = req.Metadata
	}
	return nil
}

func applyKeyActiveState(op *domain.OperatorContext, isActivePtr *bool, updated *domain.VirtualKey) error {
	if isActivePtr == nil {
		return nil
	}
	if *isActivePtr && (!updated.IsActive || updated.RevokedAt != nil) && op != nil && op.Role == domain.OperatorRoleTeamAdmin {
		return &domain.GatewayError{
			StatusCode: http.StatusForbidden,
			Type:       domain.ErrorTypePermission,
			Code:       errCodeInsufficientPerms,
			Message:    "team_admin cannot unblock or reactivate a revoked virtual key; org_admin or platform_admin is required",
		}
	}
	updated.IsActive = *isActivePtr
	if !*isActivePtr {
		if updated.RevokedAt == nil {
			now := time.Now().UTC()
			updated.RevokedAt = &now
		}
		if op != nil && op.ActorID != "" {
			updated.RevokedBy = op.ActorID
		}
	} else {
		updated.RevokedAt = nil
		updated.RevokedBy = ""
	}
	return nil
}

// RotateKey rotates an authorized virtual key with an optional grace period.
func (s *LifecycleService) RotateKey(ctx context.Context, op *domain.OperatorContext, existing *domain.VirtualKey, gracePeriodSec *int64) (*domain.VirtualKey, error) {
	if gwErr := ValidateOperatorCanMutateTargetRole(op, existing.Role, "virtual key"); gwErr != nil {
		return nil, gwErr
	}
	var gracePeriod time.Duration
	if gracePeriodSec != nil {
		if *gracePeriodSec < 0 {
			return nil, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: "invalid_grace_period", Message: "grace_period_seconds cannot be negative"}
		}
		gracePeriod = time.Duration(*gracePeriodSec) * time.Second
	}
	rotated, err := s.auth.RotateVirtualKeyWithGrace(ctx, existing.ID, gracePeriod)
	if err != nil {
		return nil, err
	}
	if s.audit != nil {
		s.audit.AuditWithDiff(ctx, rotated.OrgID, "virtual_key.rotated", "virtual_key", rotated.ID, map[string]any{
			"key_prefix":           rotated.KeyPrefix,
			fieldName:              rotated.Name,
			"grace_period_seconds": int64(gracePeriod / time.Second),
		}, existing, rotated)
	}
	return rotated, nil
}

func applySoftBudgetPatch(
	softBudget *int64,
	throttle *bool,
	fallbacks map[string][]string,
	dstSoftBudget *int64,
	dstThrottle *bool,
	dstFallbacks *map[string][]string,
) error {
	if softBudget != nil {
		if *softBudget < 0 {
			return &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: errCodeInvalidSoftBudget, Message: errMsgSoftBudgetNegative}
		}
		*dstSoftBudget = *softBudget
	}
	if throttle != nil {
		*dstThrottle = *throttle
	}
	if fallbacks != nil {
		*dstFallbacks = domain.CloneBudgetFallbacks(fallbacks)
	}
	return nil
}

func assignNonNegativeInt(val *int, errCode, errMsg string, dst *int) error {
	if val == nil {
		return nil
	}
	if *val < 0 {
		return &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: errCode, Message: errMsg}
	}
	*dst = *val
	return nil
}

func assignNonNegativeInt64(val *int64, errCode, errMsg string, dst *int64) error {
	if val == nil {
		return nil
	}
	if *val < 0 {
		return &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: errCode, Message: errMsg}
	}
	*dst = *val
	return nil
}
