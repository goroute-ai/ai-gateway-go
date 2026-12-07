package controlplane

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/auth"
	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/security/network"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

// GovernanceStore is the narrow persistence contract for GovernanceService.
type GovernanceStore interface {
	GetOrganization(ctx context.Context, id string) (*domain.Organization, error)
	ListOrganizations(ctx context.Context) ([]*domain.Organization, error)
	GetTeam(ctx context.Context, id string) (*domain.Team, error)
	GetVirtualKeyByID(ctx context.Context, id string) (*domain.VirtualKey, error)
	ListVirtualKeys(ctx context.Context, orgID string) ([]*domain.VirtualKey, error)
	UpdateVirtualKey(ctx context.Context, vk *domain.VirtualKey) error
	ListProviderCredentials(ctx context.Context, orgID string) ([]*domain.ProviderCredential, error)
	UpdateProviderCredential(ctx context.Context, cred *domain.ProviderCredential) error
	ListMCPServers(ctx context.Context, orgID string) ([]*domain.MCPServer, error)
	UpdateMCPServer(ctx context.Context, srv *domain.MCPServer) error
	ListA2AAgents(ctx context.Context, orgID string) ([]*domain.A2AAgent, error)
	UpdateA2AAgent(ctx context.Context, ag *domain.A2AAgent) error
	ListGuardrailDefinitions(ctx context.Context, orgID string, enabledOnly bool) ([]*domain.GuardrailDefinition, error)
	UpdateGuardrailDefinition(ctx context.Context, def *domain.GuardrailDefinition) error
}

// GovernanceAuthManager abstracts virtual-key mutations and cache invalidations.
type GovernanceAuthManager interface {
	IssueVirtualKey(ctx context.Context, req *domain.VirtualKey) (*domain.VirtualKey, error)
	RevokeKeyWithActor(ctx context.Context, keyID, actorID string) error
	RotateVirtualKeyWithGrace(ctx context.Context, keyID string, gracePeriod time.Duration) (*domain.VirtualKey, error)
	InvalidateOrg(ctx context.Context, orgID string)
	InvalidateTeam(ctx context.Context, teamID string)
	InvalidateKeyID(ctx context.Context, keyID string)
	InvalidateKeyHash(ctx context.Context, hash string)
}

// SpendClearer clears cached spend counters on manual spend reset.
type SpendClearer interface {
	ClearEntitySpend(ctx context.Context, scope storage.EntitySpendScope, orgID, entityID, subID string) error
}

// SessionKEKReWrapper re-wraps local in-memory operator sessions under a new KEK.
type SessionKEKReWrapper interface {
	ReWrapLocalSessions(oldVault, newVault *auth.Vault) (int, error)
}

// InvalidationPublisher publishes Redis invalidation events across replicas.
type InvalidationPublisher interface {
	PublishInvalidation(ctx context.Context, ev storage.InvalidationEvent)
}

// GovernanceServiceDeps configures dependencies for GovernanceService.
type GovernanceServiceDeps struct {
	Store             GovernanceStore
	OrgUpdateRepo     storage.OrganizationUpdateRepository
	GovRepo           storage.KeyGovernanceRepository
	DepKeyLookup      storage.DeprecatedKeyLookupRepository
	KEKRotationRepo   storage.KEKRotationRepository
	KEKStateRepo      storage.KEKStateRepository
	Auth              GovernanceAuthManager
	Vault             *auth.Vault
	KEKCoordinator    *auth.KEKCoordinator
	Sessions          SessionKEKReWrapper
	SpendClearer      SpendClearer
	RedisPublisher    InvalidationPublisher
	Cfg               *config.Config
	NetPolicy         *network.Policy
	PodID             string
	Audit             AuditRecorder
	UserBelongsToTeam func(ctx context.Context, orgID, teamID, userID string) bool
}

// GovernanceService orchestrates organization updates, key governance (block/unblock/bulk/reset),
// developer self-service keys, and vault KEK rotation.
type GovernanceService struct {
	store             GovernanceStore
	orgUpdateRepo     storage.OrganizationUpdateRepository
	govRepo           storage.KeyGovernanceRepository
	depKeyLookup      storage.DeprecatedKeyLookupRepository
	kekRotationRepo   storage.KEKRotationRepository
	kekStateRepo      storage.KEKStateRepository
	auth              GovernanceAuthManager
	vault             *auth.Vault
	kekCoordinator    *auth.KEKCoordinator
	sessions          SessionKEKReWrapper
	spendClearer      SpendClearer
	redisPublisher    InvalidationPublisher
	cfg               *config.Config
	netPolicy         *network.Policy
	podID             string
	audit             AuditRecorder
	userBelongsToTeam func(ctx context.Context, orgID, teamID, userID string) bool
}

// NewGovernanceService constructs a GovernanceService backed by narrow store contracts.
func NewGovernanceService(deps GovernanceServiceDeps) *GovernanceService {
	return &GovernanceService{
		store:             deps.Store,
		orgUpdateRepo:     deps.OrgUpdateRepo,
		govRepo:           deps.GovRepo,
		depKeyLookup:      deps.DepKeyLookup,
		kekRotationRepo:   deps.KEKRotationRepo,
		kekStateRepo:      deps.KEKStateRepo,
		auth:              deps.Auth,
		vault:             deps.Vault,
		kekCoordinator:    deps.KEKCoordinator,
		sessions:          deps.Sessions,
		spendClearer:      deps.SpendClearer,
		redisPublisher:    deps.RedisPublisher,
		cfg:               deps.Cfg,
		netPolicy:         deps.NetPolicy,
		podID:             deps.PodID,
		audit:             deps.Audit,
		userBelongsToTeam: deps.UserBelongsToTeam,
	}
}

// Store returns the underlying GovernanceStore for dynamic test-double identity checks.
func (s *GovernanceService) Store() GovernanceStore { return s.store }

// ValidateLifecycleWebhookURL validates a lifecycle webhook URL against the outbound SSRF policy.
func (s *GovernanceService) ValidateLifecycleWebhookURL(ctx context.Context, raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	parsed, err := url.Parse(trimmed)
	if err != nil || parsed.Host == "" {
		return "", &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: "invalid_webhook_url", Message: "lifecycle_webhook_url must be a valid URL with host"}
	}
	if s.netPolicy != nil {
		if err := s.netPolicy.ValidateURL(parsed); err != nil {
			return "", &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: "webhook_ssrf_blocked", Message: fmt.Sprintf("lifecycle_webhook_url rejected by outbound network security policy: %v", err)}
		}
	} else if parsed.Scheme != "https" {
		return "", &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: "invalid_webhook_scheme", Message: "lifecycle_webhook_url must use https"}
	}
	if gwErr := AuthorizeCustomBaseURL(s.cfg, auth.OperatorFromContext(ctx), parsed.String()); gwErr != nil {
		return "", gwErr
	}
	return parsed.String(), nil
}

// GetVirtualKeyByID retrieves a virtual key by ID.
func (s *GovernanceService) GetVirtualKeyByID(ctx context.Context, keyID string) (*domain.VirtualKey, error) {
	return s.store.GetVirtualKeyByID(ctx, keyID)
}

// GetTeam retrieves a team by ID.
func (s *GovernanceService) GetTeam(ctx context.Context, teamID string) (*domain.Team, error) {
	return s.store.GetTeam(ctx, teamID)
}

// GetKeySelfInfo returns a secret-scrubbed copy of the caller's active virtual key.
func (s *GovernanceService) GetKeySelfInfo(ctx context.Context, keyID string) (*domain.VirtualKey, error) {
	vk, err := s.store.GetVirtualKeyByID(ctx, keyID)
	if err != nil || vk == nil {
		return nil, &domain.GatewayError{StatusCode: http.StatusNotFound, Type: domain.ErrorTypeNotFound, Code: errCodeVirtualKeyNotFound, Message: "Virtual key not found"}
	}
	safeCopy := *vk
	safeCopy.RawKey = ""
	safeCopy.KeyHash = ""
	return &safeCopy, nil
}

// UpdateOrgInput defines partial updates to an organization.
type UpdateOrgInput struct {
	Name                        *string                       `json:"name,omitempty"`
	MaxBudgetMicros             *int64                        `json:"max_budget_micros,omitempty"`
	TempBudgetIncreaseMicros    *int64                        `json:"temp_budget_increase_micros,omitempty"`
	TempBudgetExpiresAt         *time.Time                    `json:"temp_budget_expires_at,omitempty"`
	SelfServeBudgetPolicy       *domain.SelfServeBudgetPolicy `json:"self_serve_budget_policy,omitempty"`
	SoftBudgetMicros            *int64                        `json:"soft_budget_micros,omitempty"`
	ThrottleOnBudgetExceeded    *bool                         `json:"throttle_on_budget_exceeded,omitempty"`
	BudgetFallbacks             map[string][]string           `json:"budget_fallbacks,omitempty"`
	BudgetResetPeriod           *domain.BudgetResetPeriod     `json:"budget_reset_period,omitempty"`
	RPMLimit                    *int                          `json:"rpm_limit,omitempty"`
	TPMLimit                    *int                          `json:"tpm_limit,omitempty"`
	MaxConcurrentRequests       *int                          `json:"max_concurrent_requests,omitempty"`
	BatchEnqueuedTokenLimit     *int64                        `json:"batch_enqueued_token_limit,omitempty"`
	MaxIterations               *int                          `json:"max_iterations,omitempty"`
	MaxBudgetPerSessionMicros   *int64                        `json:"max_budget_per_session_micros,omitempty"`
	EnforceGuaranteedThroughput *bool                         `json:"enforce_guaranteed_throughput,omitempty"`
	DeveloperSelfServeKeys      *bool                         `json:"developer_self_serve_keys,omitempty"`
	KeyExpiryAlertDays          []int                         `json:"key_expiry_alert_days,omitempty"`
	LifecycleWebhookURL         *string                       `json:"lifecycle_webhook_url,omitempty"`
	IsActive                    *bool                         `json:"is_active,omitempty"`
	Metadata                    map[string]string             `json:"metadata,omitempty"`
}

// UpdateOrganization validates and persists partial updates to an authorized organization.
func (s *GovernanceService) UpdateOrganization(ctx context.Context, orgID string, req *UpdateOrgInput) (*domain.Organization, error) {
	if s.orgUpdateRepo == nil {
		return nil, &domain.GatewayError{StatusCode: http.StatusNotImplemented, Type: domain.ErrorTypeServer, Code: "org_update_unsupported", Message: "Configured storage repository does not support organization updates"}
	}
	existing, err := s.store.GetOrganization(ctx, orgID)
	if err != nil || existing == nil {
		return nil, &domain.GatewayError{StatusCode: http.StatusNotFound, Type: domain.ErrorTypeNotFound, Code: "organization_not_found", Message: "Organization not found"}
	}
	updated := *existing
	if err := s.applyOrgUpdatePatch(ctx, req, &updated); err != nil {
		return nil, err
	}
	if err := s.orgUpdateRepo.UpdateOrganization(ctx, &updated); err != nil {
		return nil, err
	}
	if s.auth != nil {
		s.auth.InvalidateOrg(ctx, updated.ID)
	}
	saved, gErr := s.store.GetOrganization(ctx, updated.ID)
	if gErr != nil || saved == nil {
		saved = &updated
	}
	if s.audit != nil {
		s.audit.AuditWithDiff(ctx, saved.ID, "organization.updated", "organization", saved.ID, map[string]any{
			fieldName:                       saved.Name,
			"enforce_guaranteed_throughput": saved.EnforceGuaranteedThroughput,
			"developer_self_serve_keys":     saved.DeveloperSelfServeKeys,
		}, existing, saved)
	}
	return saved, nil
}

func (s *GovernanceService) applyOrgUpdatePatch(ctx context.Context, req *UpdateOrgInput, updated *domain.Organization) error {
	if req.Name != nil {
		trimmed := strings.TrimSpace(*req.Name)
		if trimmed == "" {
			return &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: "invalid_org_name", Message: "Organization name cannot be empty"}
		}
		updated.Name = trimmed
	}
	if req.SelfServeBudgetPolicy != nil {
		if *req.SelfServeBudgetPolicy != "" && !req.SelfServeBudgetPolicy.IsValid() {
			return &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: "invalid_self_serve_budget_policy", Message: "self_serve_budget_policy must be disabled, lower_only, or ceiling"}
		}
		updated.SelfServeBudgetPolicy = *req.SelfServeBudgetPolicy
	}
	for _, err := range []error{
		assignNonNegativeInt64(req.MaxBudgetMicros, "invalid_budget", "max_budget_micros cannot be negative", &updated.MaxBudgetMicros),
		assignNonNegativeInt64(req.TempBudgetIncreaseMicros, "invalid_temp_budget", "temp_budget_increase_micros cannot be negative", &updated.TempBudgetIncreaseMicros),
		assignNonNegativeInt64(req.SoftBudgetMicros, errCodeInvalidSoftBudget, errMsgSoftBudgetNegative, &updated.SoftBudgetMicros),
		assignNonNegativeInt(req.RPMLimit, "invalid_rpm_limit", "rpm_limit cannot be negative", &updated.RPMLimit),
		assignNonNegativeInt(req.TPMLimit, "invalid_tpm_limit", "tpm_limit cannot be negative", &updated.TPMLimit),
		assignNonNegativeInt(req.MaxConcurrentRequests, "invalid_concurrency_limit", "max_concurrent_requests cannot be negative", &updated.MaxConcurrentRequests),
	} {
		if err != nil {
			return err
		}
	}
	applyOrgOptionalFields(req, updated)
	if err := ValidateThrottleRequiresRateLimit(updated.ThrottleOnBudgetExceeded, updated.RPMLimit, updated.TPMLimit); err != nil {
		return err
	}
	if req.LifecycleWebhookURL != nil {
		cleanURL, wErr := s.ValidateLifecycleWebhookURL(ctx, *req.LifecycleWebhookURL)
		if wErr != nil {
			return wErr
		}
		updated.LifecycleWebhookURL = cleanURL
	}
	return nil
}

func applyOrgOptionalFields(req *UpdateOrgInput, updated *domain.Organization) {
	if req.TempBudgetExpiresAt != nil {
		t := req.TempBudgetExpiresAt.UTC()
		updated.TempBudgetExpiresAt = &t
	}
	if req.ThrottleOnBudgetExceeded != nil {
		updated.ThrottleOnBudgetExceeded = *req.ThrottleOnBudgetExceeded
	}
	if req.BudgetFallbacks != nil {
		updated.BudgetFallbacks = domain.CloneBudgetFallbacks(req.BudgetFallbacks)
	}
	if req.BudgetResetPeriod != nil {
		updated.BudgetResetPeriod = *req.BudgetResetPeriod
	}
	if req.BatchEnqueuedTokenLimit != nil {
		updated.BatchEnqueuedTokenLimit = *req.BatchEnqueuedTokenLimit
	}
	if req.MaxIterations != nil {
		updated.MaxIterations = *req.MaxIterations
	}
	if req.MaxBudgetPerSessionMicros != nil {
		updated.MaxBudgetPerSessionMicros = *req.MaxBudgetPerSessionMicros
	}
	if req.EnforceGuaranteedThroughput != nil {
		updated.EnforceGuaranteedThroughput = *req.EnforceGuaranteedThroughput
	}
	if req.DeveloperSelfServeKeys != nil {
		updated.DeveloperSelfServeKeys = *req.DeveloperSelfServeKeys
	}
	if req.KeyExpiryAlertDays != nil {
		cleaned := make([]int, 0, len(req.KeyExpiryAlertDays))
		for _, d := range req.KeyExpiryAlertDays {
			if d > 0 && !slices.Contains(cleaned, d) {
				cleaned = append(cleaned, d)
			}
		}
		updated.KeyExpiryAlertDays = cleaned
	}
	if req.IsActive != nil {
		updated.IsActive = *req.IsActive
	}
	if req.Metadata != nil {
		updated.Metadata = req.Metadata
	}
}

// BlockKey revokes/blocks an authorized virtual key and records an audit diff.
func (s *GovernanceService) BlockKey(ctx context.Context, op *domain.OperatorContext, vk *domain.VirtualKey, reason string) (string, error) {
	if gwErr := ValidateOperatorCanMutateTargetRole(op, vk.Role, "virtual key"); gwErr != nil {
		return "", gwErr
	}
	actorID := "master_admin"
	if op != nil && op.ActorID != "" {
		actorID = op.ActorID
	}
	if err := s.auth.RevokeKeyWithActor(ctx, vk.ID, actorID); err != nil {
		return "", err
	}
	after, _ := s.store.GetVirtualKeyByID(ctx, vk.ID)
	if s.audit != nil {
		s.audit.AuditWithDiff(ctx, vk.OrgID, "virtual_key.blocked", "virtual_key", vk.ID, map[string]any{
			"reason":     strings.TrimSpace(reason),
			"blocked_by": actorID,
		}, vk, after)
	}
	return actorID, nil
}

// UnblockKey reactivates a blocked virtual key and invalidates auth caches.
func (s *GovernanceService) UnblockKey(ctx context.Context, op *domain.OperatorContext, vk *domain.VirtualKey) (*domain.VirtualKey, error) {
	if gwErr := ValidateOperatorCanMutateTargetRole(op, vk.Role, "virtual key"); gwErr != nil {
		return nil, gwErr
	}
	if s.govRepo == nil {
		return nil, &domain.GatewayError{StatusCode: http.StatusNotImplemented, Type: domain.ErrorTypeServer, Code: errCodeGovernanceUnsupported, Message: "Configured storage repository does not support key unblocking"}
	}
	if err := s.govRepo.UnblockVirtualKey(ctx, vk.ID); err != nil {
		return nil, err
	}
	if s.auth != nil {
		s.auth.InvalidateKeyID(ctx, vk.ID)
	}
	after, _ := s.store.GetVirtualKeyByID(ctx, vk.ID)
	actorID := "master_admin"
	if op != nil && op.ActorID != "" {
		actorID = op.ActorID
	}
	if s.audit != nil {
		s.audit.AuditWithDiff(ctx, vk.OrgID, "virtual_key.unblocked", "virtual_key", vk.ID, map[string]any{
			"unblocked_by":        actorID,
			"previous_revoked_by": vk.RevokedBy,
		}, vk, after)
	}
	return after, nil
}

// ResetKeySpend resets a virtual key's accumulated spend in storage and Redis.
func (s *GovernanceService) ResetKeySpend(ctx context.Context, op *domain.OperatorContext, vk *domain.VirtualKey) error {
	if gwErr := ValidateOperatorCanMutateTargetRole(op, vk.Role, "virtual key"); gwErr != nil {
		return gwErr
	}
	if s.govRepo == nil {
		return &domain.GatewayError{StatusCode: http.StatusNotImplemented, Type: domain.ErrorTypeServer, Code: errCodeGovernanceUnsupported, Message: "Configured storage repository does not support spend reset"}
	}
	if err := s.govRepo.ResetEntitySpend(ctx, storage.EntitySpendScopeKey, vk.OrgID, vk.ID, ""); err != nil {
		return err
	}
	if s.spendClearer != nil {
		_ = s.spendClearer.ClearEntitySpend(ctx, storage.EntitySpendScopeKey, vk.OrgID, vk.ID, "")
	}
	if s.auth != nil {
		s.auth.InvalidateKeyID(ctx, vk.ID)
	}
	after, _ := s.store.GetVirtualKeyByID(ctx, vk.ID)
	if s.audit != nil {
		s.audit.AuditWithDiff(ctx, vk.OrgID, "virtual_key.spend_reset", "virtual_key", vk.ID, map[string]any{
			"previous_spent_micros": vk.SpentMicros,
		}, vk, after)
	}
	return nil
}

// ResetTeamMemberSpend resets a team member's accumulated spend in storage and Redis.
func (s *GovernanceService) ResetTeamMemberSpend(ctx context.Context, team *domain.Team, userID string) error {
	if s.govRepo == nil {
		return &domain.GatewayError{StatusCode: http.StatusNotImplemented, Type: domain.ErrorTypeServer, Code: errCodeGovernanceUnsupported, Message: "Configured storage repository does not support team member spend reset"}
	}
	if err := s.govRepo.ResetEntitySpend(ctx, storage.EntitySpendScopeTeamMember, team.OrgID, team.ID, userID); err != nil {
		return err
	}
	if s.spendClearer != nil {
		_ = s.spendClearer.ClearEntitySpend(ctx, storage.EntitySpendScopeTeamMember, team.OrgID, team.ID, userID)
	}
	if s.auth != nil {
		s.auth.InvalidateTeam(ctx, team.ID)
	}
	if s.audit != nil {
		s.audit.AuditWithDiff(ctx, team.OrgID, "team_membership.spend_reset", "team_membership", team.ID+":"+userID, map[string]any{
			fieldTeamID: team.ID,
			fieldUserID: userID,
		}, nil, map[string]any{"spent_micros": 0})
	}
	return nil
}

// BulkUpdateKeysInput defines parameters for bulk updating virtual keys.
type BulkUpdateKeysInput struct {
	OrgID           string   `json:"org_id,omitempty"`
	KeyIDs          []string `json:"key_ids"`
	IsActive        *bool    `json:"is_active,omitempty"`
	MaxBudgetMicros *int64   `json:"max_budget_micros,omitempty"`
	RPMLimit        *int     `json:"rpm_limit,omitempty"`
	TPMLimit        *int     `json:"tpm_limit,omitempty"`
	AllowedModels   []string `json:"allowed_models,omitempty"`
}

// BulkUpdateKeys validates tenant scoping, RBAC ceilings, and bulk-updates virtual keys.
func (s *GovernanceService) BulkUpdateKeys(
	ctx context.Context,
	orgID string,
	req BulkUpdateKeysInput,
	authorizeKey func(vk *domain.VirtualKey, reactivating bool) (*domain.OperatorContext, error),
) ([]*domain.VirtualKey, error) {
	normalizedIDs, err := validateBulkUpdateKeysInput(req)
	if err != nil {
		return nil, err
	}
	if s.govRepo == nil {
		return nil, &domain.GatewayError{StatusCode: http.StatusNotImplemented, Type: domain.ErrorTypeServer, Code: errCodeGovernanceUnsupported, Message: "Configured storage repository does not support bulk key updates"}
	}
	plan, err := s.prepareBulkUpdatePlan(ctx, orgID, normalizedIDs, req, authorizeKey)
	if err != nil {
		return nil, err
	}
	patch := storage.VirtualKeyBulkPatch{
		IsActive:        req.IsActive,
		MaxBudgetMicros: req.MaxBudgetMicros,
		RPMLimit:        req.RPMLimit,
		TPMLimit:        req.TPMLimit,
		AllowedModels:   req.AllowedModels,
	}
	if req.IsActive != nil && !*req.IsActive {
		patch.RevokedBy = plan.actorID
	}
	updatedKeys, err := s.govRepo.BulkUpdateVirtualKeys(ctx, plan.targetOrg, normalizedIDs, patch)
	if err != nil {
		return nil, err
	}
	s.invalidateBulkUpdatedKeys(ctx, plan.preDeprecatedHashes, updatedKeys, plan.teamSet)
	if s.audit != nil {
		s.audit.AuditWithDiff(ctx, plan.targetOrg, "virtual_key.bulk_updated", "virtual_key", plan.targetOrg, map[string]any{
			"key_ids":       normalizedIDs,
			"updated_count": len(updatedKeys),
		}, map[string]any{"keys": plan.beforeKeys}, map[string]any{"patch": patch, "keys": updatedKeys, "updated_count": len(updatedKeys)})
	}
	return updatedKeys, nil
}

type bulkUpdatePlan struct {
	targetOrg           string
	actorID             string
	beforeKeys          []*domain.VirtualKey
	preDeprecatedHashes []string
	teamSet             map[string]struct{}
}

func validateBulkUpdateKeysInput(req BulkUpdateKeysInput) ([]string, error) {
	normalizedIDs := make([]string, 0, len(req.KeyIDs))
	seen := make(map[string]struct{}, len(req.KeyIDs))
	for _, rawID := range req.KeyIDs {
		kid := strings.TrimSpace(rawID)
		if kid == "" {
			continue
		}
		if _, dup := seen[kid]; dup {
			continue
		}
		seen[kid] = struct{}{}
		normalizedIDs = append(normalizedIDs, kid)
	}
	if len(normalizedIDs) == 0 {
		return nil, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: "missing_key_ids", Message: "key_ids must contain at least one key ID"}
	}
	if len(normalizedIDs) > 250 {
		return nil, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: "too_many_keys", Message: "bulk-update supports at most 250 keys per request"}
	}
	if req.MaxBudgetMicros != nil && *req.MaxBudgetMicros < 0 {
		return nil, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: "invalid_budget", Message: "max_budget_micros cannot be negative"}
	}
	if req.RPMLimit != nil && *req.RPMLimit < 0 {
		return nil, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: "invalid_rpm_limit", Message: "rpm_limit cannot be negative"}
	}
	if req.TPMLimit != nil && *req.TPMLimit < 0 {
		return nil, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: "invalid_tpm_limit", Message: "tpm_limit cannot be negative"}
	}
	return normalizedIDs, nil
}

func (s *GovernanceService) prepareBulkUpdatePlan(
	ctx context.Context,
	orgID string,
	normalizedIDs []string,
	req BulkUpdateKeysInput,
	authorizeKey func(vk *domain.VirtualKey, reactivating bool) (*domain.OperatorContext, error),
) (*bulkUpdatePlan, error) {
	plan := &bulkUpdatePlan{
		targetOrg:  orgID,
		actorID:    "master_admin",
		beforeKeys: make([]*domain.VirtualKey, 0, len(normalizedIDs)),
		teamSet:    make(map[string]struct{}),
	}
	reactivating := req.IsActive != nil && *req.IsActive
	deactivating := req.IsActive != nil && !*req.IsActive
	for _, kid := range normalizedIDs {
		if err := s.addKeyToBulkPlan(ctx, kid, req, reactivating, deactivating, authorizeKey, plan); err != nil {
			return nil, err
		}
	}
	return plan, nil
}

func (s *GovernanceService) addKeyToBulkPlan(
	ctx context.Context,
	kid string,
	req BulkUpdateKeysInput,
	reactivating, deactivating bool,
	authorizeKey func(vk *domain.VirtualKey, reactivating bool) (*domain.OperatorContext, error),
	plan *bulkUpdatePlan,
) error {
	vk, err := s.store.GetVirtualKeyByID(ctx, kid)
	if err != nil || vk == nil {
		return &domain.GatewayError{StatusCode: http.StatusNotFound, Type: domain.ErrorTypeNotFound, Code: errCodeVirtualKeyNotFound, Message: fmt.Sprintf("Virtual key %q not found", kid)}
	}
	if plan.targetOrg == "" {
		plan.targetOrg = vk.OrgID
	} else if vk.OrgID != plan.targetOrg {
		return &domain.GatewayError{StatusCode: http.StatusForbidden, Type: domain.ErrorTypePermission, Code: errCodeCrossOrgAccessDenied, Message: "All keys in bulk-update must belong to the same organization"}
	}
	op, err := authorizeKey(vk, reactivating)
	if err != nil {
		return err
	}
	if gwErr := ValidateOperatorCanMutateTargetRole(op, vk.Role, "virtual key"); gwErr != nil {
		return gwErr
	}
	if op != nil && op.ActorID != "" {
		plan.actorID = op.ActorID
	}
	if op != nil && op.Role == domain.OperatorRoleTeamAdmin && req.MaxBudgetMicros != nil && *req.MaxBudgetMicros > 0 {
		if err := CheckSelfServeBudgetPolicy(ctx, s.store, op, vk.OrgID, vk.TeamID, vk.MaxBudgetMicros, *req.MaxBudgetMicros); err != nil {
			return err
		}
	}
	cp := *vk
	plan.beforeKeys = append(plan.beforeKeys, &cp)
	if deactivating && s.depKeyLookup != nil {
		if hashes, hErr := s.depKeyLookup.ListDeprecatedVirtualKeyHashesByKeyID(ctx, vk.ID); hErr == nil {
			plan.preDeprecatedHashes = append(plan.preDeprecatedHashes, hashes...)
		}
	}
	if vk.TeamID != "" {
		plan.teamSet[vk.TeamID] = struct{}{}
	}
	return nil
}

func (s *GovernanceService) invalidateBulkUpdatedKeys(ctx context.Context, depHashes []string, updatedKeys []*domain.VirtualKey, teamSet map[string]struct{}) {
	if s.auth == nil {
		return
	}
	for _, h := range depHashes {
		if h != "" {
			s.auth.InvalidateKeyHash(ctx, h)
		}
	}
	for _, k := range updatedKeys {
		if k != nil {
			s.auth.InvalidateKeyID(ctx, k.ID)
		}
	}
	for tid := range teamSet {
		s.auth.InvalidateTeam(ctx, tid)
	}
}

// --- Governed Developer Self-Service Keys ---

// TeamAllowsSelfServicePerm reports whether team permits a developer self-service key operation.
func TeamAllowsSelfServicePerm(team *domain.Team, perm string) bool {
	if team == nil || len(team.TeamMemberPermissions) == 0 {
		return true
	}
	for _, raw := range team.TeamMemberPermissions {
		p := strings.ToLower(strings.TrimSpace(raw))
		if p == "none" || p == "keys:none" {
			return false
		}
		if p == "*" || p == "keys:*" || p == strings.ToLower(perm) {
			return true
		}
	}
	return false
}

// RequireSelfServiceOrg validates that user is authenticated and belongs to an active org with developer_self_serve_keys enabled.
func (s *GovernanceService) RequireSelfServiceOrg(ctx context.Context, user *domain.User) (*domain.Organization, error) {
	if user == nil || user.ID == "" || user.OrgID == "" {
		return nil, &domain.GatewayError{StatusCode: http.StatusUnauthorized, Type: domain.ErrorTypeAuthentication, Code: "user_identity_required", Message: "Authenticated user identity is required"}
	}
	org, err := s.store.GetOrganization(ctx, user.OrgID)
	if err != nil || org == nil || !org.IsActive {
		return nil, &domain.GatewayError{StatusCode: http.StatusForbidden, Type: domain.ErrorTypePermission, Code: "organization_inactive", Message: "Organization not found or inactive"}
	}
	if !org.DeveloperSelfServeKeys {
		return nil, &domain.GatewayError{StatusCode: http.StatusForbidden, Type: domain.ErrorTypePermission, Code: "self_service_disabled", Message: "Developer self-service key management is disabled for your organization"}
	}
	return org, nil
}

func (s *GovernanceService) authorizeSelfServiceTeamPerm(ctx context.Context, teamID, perm string) error {
	if s.store == nil || strings.TrimSpace(teamID) == "" {
		return nil
	}
	team, _ := s.store.GetTeam(ctx, teamID)
	if team == nil || TeamAllowsSelfServicePerm(team, perm) {
		return nil
	}
	return &domain.GatewayError{StatusCode: http.StatusForbidden, Type: domain.ErrorTypePermission, Code: "team_permission_denied", Message: fmt.Sprintf("Team %q restricts self-service operation %q", team.ID, perm)}
}

// ListSelfKeys returns all scrubbed virtual keys owned by user within permitted teams.
func (s *GovernanceService) ListSelfKeys(ctx context.Context, user *domain.User) ([]*domain.VirtualKey, error) {
	if _, err := s.RequireSelfServiceOrg(ctx, user); err != nil {
		return nil, err
	}
	keys, err := s.store.ListVirtualKeys(ctx, user.OrgID)
	if err != nil {
		return nil, err
	}
	teamAllowed := make(map[string]bool)
	owned := make([]*domain.VirtualKey, 0)
	for _, k := range keys {
		if k == nil || k.UserID != user.ID {
			continue
		}
		if k.TeamID != "" && !s.isSelfServiceTeamReadAllowed(ctx, teamAllowed, k.TeamID) {
			continue
		}
		cp := *k
		cp.RawKey = ""
		cp.KeyHash = ""
		owned = append(owned, &cp)
	}
	return owned, nil
}

func (s *GovernanceService) isSelfServiceTeamReadAllowed(ctx context.Context, cache map[string]bool, teamID string) bool {
	if allowed, seen := cache[teamID]; seen {
		return allowed
	}
	team, err := s.store.GetTeam(ctx, teamID)
	allowed := err != nil || TeamAllowsSelfServicePerm(team, "keys:read")
	cache[teamID] = allowed
	return allowed
}

// SelfCreateKeyInput defines fields for creating a developer self-service virtual key.
type SelfCreateKeyInput struct {
	Name                string            `json:"name"`
	TeamID              string            `json:"team_id,omitempty"`
	KeyType             domain.KeyType    `json:"key_type,omitempty"`
	AllowedModels       []string          `json:"allowed_models,omitempty"`
	AllowedEndpoints    []string          `json:"allowed_endpoints,omitempty"`
	MaxBudgetMicros     int64             `json:"max_budget_micros,omitempty"`
	SoftBudgetMicros    int64             `json:"soft_budget_micros,omitempty"`
	RPMLimit            int               `json:"rpm_limit,omitempty"`
	TPMLimit            int               `json:"tpm_limit,omitempty"`
	RotationIntervalSec int64             `json:"rotation_interval_sec,omitempty"`
	ExpiresAt           *time.Time        `json:"expires_at,omitempty"`
	Tags                []string          `json:"tags,omitempty"`
	Metadata            map[string]string `json:"metadata,omitempty"`
}

// CreateSelfKey validates self-service key constraints and issues a developer key.
func (s *GovernanceService) CreateSelfKey(ctx context.Context, user *domain.User, req SelfCreateKeyInput) (*domain.VirtualKey, error) {
	org, err := s.RequireSelfServiceOrg(ctx, user)
	if err != nil {
		return nil, err
	}
	name, keyType, err := validateSelfCreateKeyInput(req)
	if err != nil {
		return nil, err
	}
	teamID, err := s.resolveSelfServiceTeamID(ctx, user, req.TeamID)
	if err != nil {
		return nil, err
	}
	if err := s.validateSelfKeyBudgetAndThroughput(ctx, org, user, teamID, req); err != nil {
		return nil, err
	}
	lockedRole := user.Role
	if IsPrivilegedOrgOrPlatformRole(lockedRole) {
		lockedRole = domain.RoleDeveloper
	}
	vk, err := s.auth.IssueVirtualKey(ctx, &domain.VirtualKey{
		OrgID:               user.OrgID,
		TeamID:              teamID,
		UserID:              user.ID,
		Name:                name,
		Role:                lockedRole,
		KeyType:             keyType,
		AllowedModels:       req.AllowedModels,
		AllowedEndpoints:    req.AllowedEndpoints,
		MaxBudgetMicros:     req.MaxBudgetMicros,
		SoftBudgetMicros:    req.SoftBudgetMicros,
		RPMLimit:            req.RPMLimit,
		TPMLimit:            req.TPMLimit,
		RotationIntervalSec: req.RotationIntervalSec,
		ExpiresAt:           req.ExpiresAt,
		CanImpersonate:      false,
		Tags:                req.Tags,
		Metadata:            req.Metadata,
	})
	if err != nil {
		return nil, err
	}
	if s.audit != nil {
		s.audit.AuditWithDiff(ctx, vk.OrgID, "virtual_key.self_service_issued", "virtual_key", vk.ID, map[string]any{
			fieldUserID: user.ID,
			fieldTeamID: teamID,
			"key_type":  vk.KeyType,
		}, nil, vk)
	}
	return vk, nil
}

func validateSelfCreateKeyInput(req SelfCreateKeyInput) (string, domain.KeyType, error) {
	name := strings.TrimSpace(req.Name)
	if name == "" {
		return "", "", &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: "invalid_key_name", Message: "Key name is required"}
	}
	if req.MaxBudgetMicros < 0 || req.SoftBudgetMicros < 0 || req.RPMLimit < 0 || req.TPMLimit < 0 || req.RotationIntervalSec < 0 {
		return "", "", &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: "invalid_limits", Message: "Budgets, rate limits, and rotation interval cannot be negative"}
	}
	keyType := auth.NormalizeKeyType(req.KeyType)
	if req.KeyType == "" {
		keyType = domain.KeyTypeLLMAPI
	}
	if keyType != domain.KeyTypeLLMAPI {
		return "", "", &domain.GatewayError{StatusCode: http.StatusForbidden, Type: domain.ErrorTypePermission, Code: "key_type_not_allowed", Message: `Self-service keys only permit key_type "llm_api"`}
	}
	if HasDisallowedTeamAdminEndpoint(req.AllowedEndpoints) {
		return "", "", &domain.GatewayError{StatusCode: http.StatusForbidden, Type: domain.ErrorTypePermission, Code: errCodeInsufficientPerms, Message: "Self-service keys cannot specify wildcard, /admin, or /scim allowed_endpoints"}
	}
	return name, keyType, nil
}

func (s *GovernanceService) resolveSelfServiceTeamID(ctx context.Context, user *domain.User, reqTeamID string) (string, error) {
	teamID := strings.TrimSpace(reqTeamID)
	if teamID == "" {
		teamID = user.TeamID
	}
	if teamID != "" && s.userBelongsToTeam != nil && !s.userBelongsToTeam(ctx, user.OrgID, teamID, user.ID) {
		return "", &domain.GatewayError{StatusCode: http.StatusForbidden, Type: domain.ErrorTypePermission, Code: errCodeCrossTeamAccessDenied, Message: "Self-service key cannot be bound to a team you do not belong to"}
	}
	if teamID == "" {
		return "", &domain.GatewayError{StatusCode: http.StatusForbidden, Type: domain.ErrorTypePermission, Code: "team_membership_required", Message: "Self-service keys must belong to one of your active teams"}
	}
	if err := s.authorizeSelfServiceTeamPerm(ctx, teamID, "keys:create"); err != nil {
		return "", err
	}
	return teamID, nil
}

func (s *GovernanceService) validateSelfKeyBudgetAndThroughput(ctx context.Context, org *domain.Organization, user *domain.User, teamID string, req SelfCreateKeyInput) error {
	if org.SelfServeBudgetPolicy == domain.SelfServeBudgetDisabled {
		if req.MaxBudgetMicros != 0 {
			return &domain.GatewayError{StatusCode: http.StatusForbidden, Type: domain.ErrorTypePermission, Code: "self_serve_budget_disabled", Message: "Self-service budget override is disabled by your organization"}
		}
	} else if op := auth.OperatorFromContext(ctx); op != nil && req.MaxBudgetMicros > 0 {
		if err := CheckSelfServeBudgetPolicy(ctx, s.store, op, user.OrgID, teamID, 0, req.MaxBudgetMicros); err != nil {
			return err
		}
	}
	return CheckGuaranteedThroughput(ctx, s.store, s.govRepo, user.OrgID, teamID, "", req.RPMLimit, req.TPMLimit)
}

// RevokeSelfKey revokes a self-service virtual key owned by user.
func (s *GovernanceService) RevokeSelfKey(ctx context.Context, user *domain.User, keyID string) error {
	if _, err := s.RequireSelfServiceOrg(ctx, user); err != nil {
		return err
	}
	vk, err := s.store.GetVirtualKeyByID(ctx, keyID)
	if err != nil || vk == nil || vk.OrgID != user.OrgID || vk.UserID != user.ID {
		return &domain.GatewayError{StatusCode: http.StatusNotFound, Type: domain.ErrorTypeNotFound, Code: errCodeVirtualKeyNotFound, Message: "Self-service virtual key not found"}
	}
	if err := s.authorizeSelfServiceTeamPerm(ctx, vk.TeamID, "keys:revoke"); err != nil {
		return err
	}
	if err := s.auth.RevokeKeyWithActor(ctx, keyID, user.ID); err != nil {
		return err
	}
	after, _ := s.store.GetVirtualKeyByID(ctx, keyID)
	if s.audit != nil {
		s.audit.AuditWithDiff(ctx, vk.OrgID, "virtual_key.self_service_revoked", "virtual_key", keyID, map[string]any{fieldUserID: user.ID}, vk, after)
	}
	return nil
}

// RotateSelfKey rotates a self-service virtual key owned by user.
func (s *GovernanceService) RotateSelfKey(ctx context.Context, user *domain.User, keyID string, graceSec int64) (*domain.VirtualKey, error) {
	if _, err := s.RequireSelfServiceOrg(ctx, user); err != nil {
		return nil, err
	}
	vk, err := s.store.GetVirtualKeyByID(ctx, keyID)
	if err != nil || vk == nil || vk.OrgID != user.OrgID || vk.UserID != user.ID {
		return nil, &domain.GatewayError{StatusCode: http.StatusNotFound, Type: domain.ErrorTypeNotFound, Code: errCodeVirtualKeyNotFound, Message: "Self-service virtual key not found"}
	}
	if err := s.authorizeSelfServiceTeamPerm(ctx, vk.TeamID, "keys:rotate"); err != nil {
		return nil, err
	}
	grace := max(time.Duration(graceSec)*time.Second, 0)
	rotated, err := s.auth.RotateVirtualKeyWithGrace(ctx, keyID, grace)
	if err != nil {
		return nil, err
	}
	if s.audit != nil {
		s.audit.AuditWithDiff(ctx, vk.OrgID, "virtual_key.self_service_rotated", "virtual_key", keyID, map[string]any{fieldUserID: user.ID}, vk, rotated)
	}
	return rotated, nil
}
