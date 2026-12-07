package controlplane

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

// QuotaAdminStore is the narrow store interface for QuotaAdminService.
type QuotaAdminStore interface {
	GetVirtualKeyByID(ctx context.Context, id string) (*domain.VirtualKey, error)
	UpdateVirtualKey(ctx context.Context, vk *domain.VirtualKey) error
}

// QuotaRBACInvalidator invalidates scoped RBAC caches for quotas, budget windows, end users, tags, and model access groups.
type QuotaRBACInvalidator interface {
	InvalidatePolicyScope(ctx context.Context, scope, orgID string)
	InvalidateEndUser(ctx context.Context, orgID, endUserID string)
}

// KeyCacheInvalidator invalidates cached virtual keys.
type KeyCacheInvalidator interface {
	InvalidateKeyID(ctx context.Context, keyID string)
}

// QuotaAdminServiceDeps configures dependencies for QuotaAdminService.
type QuotaAdminServiceDeps struct {
	Store       QuotaAdminStore
	QuotaRepo   storage.QuotaPolicyRepository
	BudgetRepo  storage.BudgetWindowRepository
	TempRepo    storage.TempBudgetRepository
	EndUserRepo storage.EndUserRepository
	TagRepo     storage.TagRepository
	MAGRepo     storage.ModelAccessGroupRepository
	RBAC        QuotaRBACInvalidator
	KeyCache    KeyCacheInvalidator
	Audit       AuditRecorder
}

// QuotaAdminService orchestrates quota policies, multi-window budgets, temporary boosts,
// end users, tags, and model access groups.
type QuotaAdminService struct {
	store       QuotaAdminStore
	quotaRepo   storage.QuotaPolicyRepository
	budgetRepo  storage.BudgetWindowRepository
	tempRepo    storage.TempBudgetRepository
	endUserRepo storage.EndUserRepository
	tagRepo     storage.TagRepository
	magRepo     storage.ModelAccessGroupRepository
	rbac        QuotaRBACInvalidator
	keyCache    KeyCacheInvalidator
	audit       AuditRecorder
}

// NewQuotaAdminService constructs a QuotaAdminService backed by narrow store contracts.
func NewQuotaAdminService(deps QuotaAdminServiceDeps) *QuotaAdminService {
	return &QuotaAdminService{
		store:       deps.Store,
		quotaRepo:   deps.QuotaRepo,
		budgetRepo:  deps.BudgetRepo,
		tempRepo:    deps.TempRepo,
		endUserRepo: deps.EndUserRepo,
		tagRepo:     deps.TagRepo,
		magRepo:     deps.MAGRepo,
		rbac:        deps.RBAC,
		keyCache:    deps.KeyCache,
		audit:       deps.Audit,
	}
}

// Store returns the underlying QuotaAdminStore for dynamic test-double identity checks.
func (s *QuotaAdminService) Store() QuotaAdminStore { return s.store }

// NormalizeQuotaScopeType maps legacy aliases to canonical QuotaScopeType values.
func NormalizeQuotaScopeType(raw domain.QuotaScopeType) domain.QuotaScopeType {
	norm := domain.QuotaScopeType(strings.ToLower(strings.TrimSpace(string(raw))))
	switch norm {
	case "virtual_key":
		return domain.QuotaScopeKey
	case "model_per_virtual_key":
		return domain.QuotaScopeModelPerKey
	default:
		return norm
	}
}

// UpsertQuotaPolicyInput defines parameters for upserting a quota policy.
type UpsertQuotaPolicyInput struct {
	ID                        string                   `json:"id,omitempty"`
	OrgID                     string                   `json:"org_id"`
	ScopeType                 domain.QuotaScopeType    `json:"scope_type"`
	ScopeID                   string                   `json:"scope_id"`
	ModelPattern              string                   `json:"model_pattern,omitempty"`
	RPMLimit                  int                      `json:"rpm_limit,omitempty"`
	RPDLimit                  int64                    `json:"rpd_limit,omitempty"`
	TPMLimit                  int                      `json:"tpm_limit,omitempty"`
	ITPMLimit                 int                      `json:"itpm_limit,omitempty"`
	OTPMLimit                 int                      `json:"otpm_limit,omitempty"`
	TPDLimit                  int64                    `json:"tpd_limit,omitempty"`
	MaxConcurrent             int                      `json:"max_concurrent,omitempty"`
	MaxBudgetMicros           int64                    `json:"max_budget_micros,omitempty"`
	MaxBudgetPerSessionMicros int64                    `json:"max_budget_per_session_micros,omitempty"`
	BudgetResetPeriod         domain.BudgetResetPeriod `json:"budget_reset_period,omitempty"`
	BudgetResetAt             *time.Time               `json:"budget_reset_at,omitempty"`
	MaxIterations             int                      `json:"max_iterations,omitempty"`
	WindowTTLSec              int                      `json:"window_ttl_sec,omitempty"`
	IsActive                  *bool                    `json:"is_active,omitempty"`
}

func errQuotaPoliciesUnsupported() *domain.GatewayError {
	return &domain.GatewayError{StatusCode: http.StatusNotImplemented, Type: domain.ErrorTypeServer, Code: "quota_policies_unsupported", Message: "Configured storage repository does not support quota policies"}
}

func errBudgetWindowsUnsupported() *domain.GatewayError {
	return &domain.GatewayError{StatusCode: http.StatusNotImplemented, Type: domain.ErrorTypeServer, Code: "budget_windows_unsupported", Message: "Configured storage repository does not support budget windows"}
}

// UpsertQuotaPolicy validates and upserts a quota policy.
func (s *QuotaAdminService) UpsertQuotaPolicy(ctx context.Context, in UpsertQuotaPolicyInput) (*domain.QuotaPolicy, error) {
	if s.quotaRepo == nil {
		return nil, errQuotaPoliciesUnsupported()
	}
	isActive := true
	if in.IsActive != nil {
		isActive = *in.IsActive
	}
	maxBudget := in.MaxBudgetMicros
	if maxBudget == 0 && in.MaxBudgetPerSessionMicros != 0 {
		maxBudget = in.MaxBudgetPerSessionMicros
	}
	if in.RPDLimit < 0 {
		return nil, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: "invalid_quota_policy", Message: "rpd_limit must be non-negative"}
	}
	policy := &domain.QuotaPolicy{
		ID:                strings.TrimSpace(in.ID),
		OrgID:             in.OrgID,
		ScopeType:         NormalizeQuotaScopeType(in.ScopeType),
		ScopeID:           in.ScopeID,
		ModelPattern:      in.ModelPattern,
		RPMLimit:          in.RPMLimit,
		RPDLimit:          in.RPDLimit,
		TPMLimit:          in.TPMLimit,
		ITPMLimit:         in.ITPMLimit,
		OTPMLimit:         in.OTPMLimit,
		TPDLimit:          in.TPDLimit,
		MaxConcurrent:     in.MaxConcurrent,
		MaxBudgetMicros:   maxBudget,
		BudgetResetPeriod: in.BudgetResetPeriod,
		BudgetResetAt:     in.BudgetResetAt,
		MaxIterations:     in.MaxIterations,
		WindowTTLSec:      in.WindowTTLSec,
		IsActive:          isActive,
	}
	if err := s.quotaRepo.UpsertQuotaPolicy(ctx, policy); err != nil {
		if errors.Is(err, storage.ErrConflict) {
			return nil, &domain.GatewayError{StatusCode: http.StatusConflict, Type: domain.ErrorTypeInvalidRequest, Code: "quota_policy_conflict", Message: err.Error()}
		}
		return nil, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: "invalid_quota_policy", Message: err.Error()}
	}
	if s.rbac != nil {
		s.rbac.InvalidatePolicyScope(ctx, "rbac_quotas", policy.OrgID)
	}
	if s.audit != nil {
		s.audit.AuditWithDiff(ctx, policy.OrgID, "quota_policy.upserted", "quota_policy", policy.ID, map[string]any{
			"scope_type":    policy.ScopeType,
			"scope_id":      policy.ScopeID,
			"model_pattern": policy.ModelPattern,
			fieldIsActive:   policy.IsActive,
		}, nil, policy)
	}
	return policy, nil
}

// ListQuotaPolicies lists quota policies matching filter.
func (s *QuotaAdminService) ListQuotaPolicies(ctx context.Context, filter storage.QuotaPolicyFilter) ([]*domain.QuotaPolicy, error) {
	if s.quotaRepo == nil {
		return nil, errQuotaPoliciesUnsupported()
	}
	list, err := s.quotaRepo.ListQuotaPolicies(ctx, filter)
	if err != nil {
		return nil, err
	}
	if list == nil {
		return []*domain.QuotaPolicy{}, nil
	}
	return list, nil
}

// GetQuotaPolicy fetches a quota policy by ID.
func (s *QuotaAdminService) GetQuotaPolicy(ctx context.Context, policyID string) (*domain.QuotaPolicy, error) {
	if s.quotaRepo == nil {
		return nil, errQuotaPoliciesUnsupported()
	}
	return s.quotaRepo.GetQuotaPolicy(ctx, policyID)
}

// DeleteQuotaPolicy deletes an authorized quota policy and invalidates RBAC caches.
func (s *QuotaAdminService) DeleteQuotaPolicy(ctx context.Context, existing *domain.QuotaPolicy) error {
	if s.quotaRepo == nil {
		return errQuotaPoliciesUnsupported()
	}
	if err := s.quotaRepo.DeleteQuotaPolicy(ctx, existing.ID); err != nil {
		return err
	}
	if s.rbac != nil {
		s.rbac.InvalidatePolicyScope(ctx, "rbac_quotas", existing.OrgID)
	}
	if s.audit != nil {
		s.audit.AuditWithDiff(ctx, existing.OrgID, "quota_policy.deleted", "quota_policy", existing.ID, map[string]any{
			"scope_type":    existing.ScopeType,
			"scope_id":      existing.ScopeID,
			"model_pattern": existing.ModelPattern,
		}, existing, nil)
	}
	return nil
}

// UpsertBudgetWindowInput defines parameters for upserting a multi-window budget limit.
type UpsertBudgetWindowInput struct {
	ID              string                  `json:"id,omitempty"`
	OrgID           string                  `json:"org_id"`
	ScopeType       domain.QuotaScopeType   `json:"scope_type"`
	ScopeID         string                  `json:"scope_id"`
	WindowType      domain.BudgetWindowType `json:"window_type"`
	MaxBudgetMicros int64                   `json:"max_budget_micros"`
	WindowResetAt   *time.Time              `json:"window_reset_at,omitempty"`
}

// UpsertBudgetWindow validates and upserts a budget window limit.
func (s *QuotaAdminService) UpsertBudgetWindow(ctx context.Context, in UpsertBudgetWindowInput) (*domain.BudgetWindowLimit, error) {
	if s.budgetRepo == nil {
		return nil, errBudgetWindowsUnsupported()
	}
	limit := &domain.BudgetWindowLimit{
		ID:              strings.TrimSpace(in.ID),
		OrgID:           in.OrgID,
		ScopeType:       NormalizeQuotaScopeType(in.ScopeType),
		ScopeID:         in.ScopeID,
		WindowType:      in.WindowType,
		MaxBudgetMicros: in.MaxBudgetMicros,
	}
	if in.WindowResetAt != nil {
		limit.WindowResetAt = in.WindowResetAt.UTC()
	}
	if err := s.budgetRepo.UpsertBudgetWindowLimit(ctx, limit); err != nil {
		if errors.Is(err, storage.ErrConflict) {
			return nil, &domain.GatewayError{StatusCode: http.StatusConflict, Type: domain.ErrorTypeInvalidRequest, Code: "budget_window_conflict", Message: err.Error()}
		}
		return nil, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: "invalid_budget_window", Message: err.Error()}
	}
	if s.rbac != nil {
		s.rbac.InvalidatePolicyScope(ctx, "rbac_bw", limit.OrgID)
	}
	if s.audit != nil {
		s.audit.AuditWithDiff(ctx, limit.OrgID, "budget_window.upserted", "budget_window", limit.ID, map[string]any{
			"scope_type":        limit.ScopeType,
			"scope_id":          limit.ScopeID,
			"window_type":       limit.WindowType,
			"max_budget_micros": limit.MaxBudgetMicros,
		}, nil, limit)
	}
	return limit, nil
}

// ListBudgetWindows lists budget window limits matching filter.
func (s *QuotaAdminService) ListBudgetWindows(ctx context.Context, filter storage.BudgetWindowFilter) ([]*domain.BudgetWindowLimit, error) {
	if s.budgetRepo == nil {
		return nil, errBudgetWindowsUnsupported()
	}
	list, err := s.budgetRepo.ListBudgetWindowLimits(ctx, filter)
	if err != nil {
		return nil, err
	}
	if list == nil {
		return []*domain.BudgetWindowLimit{}, nil
	}
	return list, nil
}

// TempBudgetInput defines parameters for setting a temporary virtual-key budget increase.
type TempBudgetInput struct {
	OrgID                    *string    `json:"org_id,omitempty"`
	TempBudgetIncreaseMicros *int64     `json:"temp_budget_increase_micros,omitempty"`
	IncreaseMicros           *int64     `json:"increase_micros,omitempty"`
	TempBudgetExpiresAt      *time.Time `json:"temp_budget_expires_at,omitempty"`
	ExpiresAt                *time.Time `json:"expires_at,omitempty"`
	TTLSeconds               *int64     `json:"ttl_seconds,omitempty"`
	DurationSeconds          *int64     `json:"duration_seconds,omitempty"`
}

// GetVirtualKeyByID fetches a virtual key by ID.
func (s *QuotaAdminService) GetVirtualKeyByID(ctx context.Context, keyID string) (*domain.VirtualKey, error) {
	return s.store.GetVirtualKeyByID(ctx, keyID)
}

// SetKeyTempBudget validates and persists a temporary budget boost on an authorized virtual key.
func (s *QuotaAdminService) SetKeyTempBudget(ctx context.Context, op *domain.OperatorContext, existing *domain.VirtualKey, in TempBudgetInput) (*domain.VirtualKey, error) {
	if gwErr := ValidateOperatorCanMutateTargetRole(op, existing.Role, "virtual key"); gwErr != nil {
		return nil, gwErr
	}
	increaseMicros, expiresAt, err := resolveTempBudgetParams(in, time.Now().UTC())
	if err != nil {
		return nil, err
	}
	if s.tempRepo != nil {
		if err := s.tempRepo.SetTempBudgetBoost(ctx, domain.QuotaScopeKey, existing.ID, increaseMicros, expiresAt); err != nil {
			return nil, err
		}
	} else {
		updated := *existing
		updated.TempBudgetIncreaseMicros = increaseMicros
		updated.TempBudgetExpiresAt = expiresAt
		if err := s.store.UpdateVirtualKey(ctx, &updated); err != nil {
			return nil, err
		}
	}
	if s.keyCache != nil {
		s.keyCache.InvalidateKeyID(ctx, existing.ID)
	}
	saved, err := s.store.GetVirtualKeyByID(ctx, existing.ID)
	if err != nil || saved == nil {
		cp := *existing
		cp.TempBudgetIncreaseMicros = increaseMicros
		cp.TempBudgetExpiresAt = expiresAt
		saved = &cp
	}
	if s.audit != nil {
		s.audit.AuditWithDiff(ctx, existing.OrgID, "virtual_key.temp_budget_updated", "virtual_key", existing.ID, map[string]any{
			"temp_budget_increase_micros": increaseMicros,
			"temp_budget_expires_at":      expiresAt,
		}, existing, saved)
	}
	return saved, nil
}

func resolveTempBudgetParams(in TempBudgetInput, now time.Time) (int64, *time.Time, error) {
	ttlSeconds := in.TTLSeconds
	if ttlSeconds == nil && in.DurationSeconds != nil {
		ttlSeconds = in.DurationSeconds
	}
	var increaseMicros int64
	switch {
	case in.TempBudgetIncreaseMicros != nil:
		increaseMicros = *in.TempBudgetIncreaseMicros
	case in.IncreaseMicros != nil:
		increaseMicros = *in.IncreaseMicros
	default:
		return 0, nil, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: "missing_temp_budget_increase", Message: "temp_budget_increase_micros is required"}
	}
	if increaseMicros < 0 {
		return 0, nil, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: "invalid_temp_budget", Message: "temp_budget_increase_micros cannot be negative"}
	}
	expiresAt, err := resolveTempBudgetExpiry(in.TempBudgetExpiresAt, in.ExpiresAt, ttlSeconds, increaseMicros, now)
	if err != nil {
		return 0, nil, err
	}
	return increaseMicros, expiresAt, nil
}

func resolveTempBudgetExpiry(tempExp, exp *time.Time, ttlSec *int64, increaseMicros int64, now time.Time) (*time.Time, error) {
	var expiresAt *time.Time
	switch {
	case tempExp != nil:
		t := tempExp.UTC()
		expiresAt = &t
	case exp != nil:
		t := exp.UTC()
		expiresAt = &t
	case ttlSec != nil:
		if *ttlSec <= 0 && increaseMicros > 0 {
			return nil, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: "invalid_temp_budget_expiry", Message: "ttl_seconds must be positive"}
		}
		if *ttlSec > 0 {
			t := now.Add(time.Duration(*ttlSec) * time.Second)
			expiresAt = &t
		}
	}
	if increaseMicros == 0 {
		return nil, nil
	}
	if expiresAt == nil {
		return nil, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: "missing_temp_budget_expiry", Message: "temp_budget_expires_at or positive ttl_seconds is required when temp_budget_increase_micros > 0"}
	}
	if !expiresAt.After(now) {
		return nil, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: "invalid_temp_budget_expiry", Message: "temp_budget_expires_at must be in the future"}
	}
	return expiresAt, nil
}
