package controlplane

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"github.com/goroute-ai/ai-gateway-go/internal/auth"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

// KeyServiceDeps configures dependencies for KeyService.
type KeyServiceDeps struct {
	Store                    KeyStore
	GovernanceStore          storage.KeyGovernanceRepository
	ProjectLookup            func(ctx context.Context, projectID string) (*domain.Project, bool, error)
	Issuer                   KeyIssuer
	Audit                    AuditRecorder
	ValidateTeamTargetUser   func(ctx context.Context, op *domain.OperatorContext, orgID, userID string) error
	EnforceSelfServeBudget   func(ctx context.Context, op *domain.OperatorContext, orgID, teamID string, currentMax, requestedMax int64) error
	EnforceGuaranteedThrough func(ctx context.Context, orgID, teamID, excludeKeyID string, rpm, tpm int) error
}

// KeyService orchestrates virtual API key issuance, filtered listing, and revocation.
type KeyService struct {
	store                    KeyStore
	governance               storage.KeyGovernanceRepository
	projectLookup            func(ctx context.Context, projectID string) (*domain.Project, bool, error)
	issuer                   KeyIssuer
	audit                    AuditRecorder
	validateTeamTargetUser   func(ctx context.Context, op *domain.OperatorContext, orgID, userID string) error
	enforceSelfServeBudget   func(ctx context.Context, op *domain.OperatorContext, orgID, teamID string, currentMax, requestedMax int64) error
	enforceGuaranteedThrough func(ctx context.Context, orgID, teamID, excludeKeyID string, rpm, tpm int) error
}

// NewKeyService constructs a KeyService backed by narrow store and auth contracts.
func NewKeyService(deps KeyServiceDeps) *KeyService {
	return &KeyService{
		store:                    deps.Store,
		governance:               deps.GovernanceStore,
		projectLookup:            deps.ProjectLookup,
		issuer:                   deps.Issuer,
		audit:                    deps.Audit,
		validateTeamTargetUser:   deps.ValidateTeamTargetUser,
		enforceSelfServeBudget:   deps.EnforceSelfServeBudget,
		enforceGuaranteedThrough: deps.EnforceGuaranteedThrough,
	}
}

// Store returns the underlying KeyStore for dynamic test-double identity checks.
func (s *KeyService) Store() KeyStore { return s.store }

// IssueKeyInput carries the normalized virtual key creation request and tri-state options.
type IssueKeyInput struct {
	Key       domain.VirtualKey
	IssueOpts auth.IssueVirtualKeyOptions
	Authorize func(orgID, teamID string) (*domain.OperatorContext, error)
}

// IssueKey validates scope, project membership, RBAC role ceilings, budgets, and issues a virtual key.
func (s *KeyService) IssueKey(ctx context.Context, in IssueKeyInput) (*domain.VirtualKey, error) {
	req := in.Key
	if strings.TrimSpace(req.OrgID) == "" {
		return nil, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: "invalid_org_id", Message: "org_id is required"}
	}
	req.TeamID = strings.TrimSpace(req.TeamID)
	req.ProjectID = strings.TrimSpace(req.ProjectID)
	req.UserID = strings.TrimSpace(req.UserID)

	if err := s.validateProjectBinding(ctx, &req, in.Authorize); err != nil {
		return nil, err
	}
	op, err := in.Authorize(req.OrgID, req.TeamID)
	if err != nil {
		return nil, err
	}
	if err := s.validateKeyIssuePolicy(ctx, op, &req); err != nil {
		return nil, err
	}
	if err := validateKeyNumericAndThrottle(&req); err != nil {
		return nil, err
	}
	req.AllowedRoutingTags = NormalizeRoutingTags(req.AllowedRoutingTags)
	if s.enforceGuaranteedThrough != nil {
		if gwErr := s.enforceGuaranteedThrough(ctx, req.OrgID, req.TeamID, "", req.RPMLimit, req.TPMLimit); gwErr != nil {
			return nil, gwErr
		}
	}
	vk, err := s.issuer.IssueVirtualKeyWithOptions(ctx, &req, in.IssueOpts)
	if err != nil {
		return nil, err
	}
	if s.audit != nil {
		s.audit.AuditWithDiff(ctx, vk.OrgID, "virtual_key.issued", "virtual_key", vk.ID, map[string]any{
			"key_prefix":            vk.KeyPrefix,
			"name":                  vk.Name,
			"key_type":              vk.KeyType,
			"can_impersonate":       vk.CanImpersonate,
			"rotation_interval_sec": vk.RotationIntervalSec,
			"min_priority_rank":     vk.MinPriorityRank,
		}, nil, vk)
	}
	return vk, nil
}

func (s *KeyService) validateProjectBinding(ctx context.Context, req *domain.VirtualKey, authorize func(orgID, teamID string) (*domain.OperatorContext, error)) error {
	if req.ProjectID == "" {
		return nil
	}
	if s.projectLookup == nil {
		if _, err := authorize(req.OrgID, req.TeamID); err != nil {
			return err
		}
		return &domain.GatewayError{
			StatusCode: http.StatusNotImplemented,
			Type:       domain.ErrorTypeServer,
			Code:       "projects_unsupported",
			Message:    "Configured storage repository does not support projects",
		}
	}
	proj, supported, pErr := s.projectLookup(ctx, req.ProjectID)
	if !supported {
		if _, err := authorize(req.OrgID, req.TeamID); err != nil {
			return err
		}
		return &domain.GatewayError{
			StatusCode: http.StatusNotImplemented,
			Type:       domain.ErrorTypeServer,
			Code:       "projects_unsupported",
			Message:    "Configured storage repository does not support projects",
		}
	}
	if pErr != nil || proj == nil {
		if _, err := authorize(req.OrgID, req.TeamID); err != nil {
			return err
		}
		return &domain.GatewayError{
			StatusCode: http.StatusNotFound,
			Type:       domain.ErrorTypeNotFound,
			Code:       "project_not_found",
			Message:    "Project not found",
		}
	}
	if req.TeamID == "" {
		req.TeamID = proj.TeamID
	}
	opCheck, err := authorize(req.OrgID, req.TeamID)
	if err != nil {
		return err
	}
	if proj.OrgID != req.OrgID {
		return &domain.GatewayError{
			StatusCode: http.StatusForbidden,
			Type:       domain.ErrorTypePermission,
			Code:       errCodeCrossOrgAccessDenied,
			Message:    "Project does not belong to the requested organization",
		}
	}
	if proj.TeamID != req.TeamID {
		if opCheck != nil && opCheck.Role == domain.OperatorRoleTeamAdmin {
			return &domain.GatewayError{
				StatusCode: http.StatusForbidden,
				Type:       domain.ErrorTypePermission,
				Code:       "cross_team_access_denied",
				Message:    "Project does not belong to your team",
			}
		}
		return &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "project_team_mismatch",
			Message:    "Project does not belong to the specified team",
		}
	}
	return nil
}

func (s *KeyService) validateKeyIssuePolicy(ctx context.Context, op *domain.OperatorContext, req *domain.VirtualKey) error {
	if req.KeyType != "" && !auth.IsValidKeyType(req.KeyType) {
		return &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "invalid_key_type",
			Message:    fmt.Sprintf("unsupported key_type %q", req.KeyType),
		}
	}
	if op != nil && op.Role == domain.OperatorRoleTeamAdmin && req.AllowedEndpoints == nil {
		normKT := auth.NormalizeKeyType(req.KeyType)
		if normKT == domain.KeyTypeDefault || normKT == domain.KeyTypeServiceAccount {
			req.AllowedEndpoints = append([]string(nil), domain.DefaultAllowedEndpoints...)
		}
	}
	effective := auth.PreviewKeyTypePreset(req)
	if effective.AllowedEndpoints == nil {
		effective.AllowedEndpoints = []string{"*"}
	}
	if effective.Role == domain.RolePlatformAdmin && (op == nil || op.Role != domain.OperatorRolePlatformAdmin) {
		return &domain.GatewayError{
			StatusCode: http.StatusForbidden,
			Type:       domain.ErrorTypePermission,
			Code:       errCodePlatformAdminRequired,
			Message:    "Only platform_admin can issue platform_admin keys",
		}
	}
	if op == nil || op.Role != domain.OperatorRoleTeamAdmin {
		return nil
	}
	return s.validateTeamAdminKeyIssue(ctx, op, req, &effective)
}

func (s *KeyService) validateTeamAdminKeyIssue(ctx context.Context, op *domain.OperatorContext, req, effective *domain.VirtualKey) error {
	if effective.CanImpersonate {
		return &domain.GatewayError{
			StatusCode: http.StatusForbidden,
			Type:       domain.ErrorTypePermission,
			Code:       errCodeInsufficientPerms,
			Message:    "team_admin cannot issue virtual keys with can_impersonate enabled",
		}
	}
	if HasDisallowedTeamAdminEndpoint(effective.AllowedEndpoints) {
		return &domain.GatewayError{
			StatusCode: http.StatusForbidden,
			Type:       domain.ErrorTypePermission,
			Code:       errCodeInsufficientPerms,
			Message:    "team_admin cannot issue virtual keys with wildcard, /admin, or /scim allowed_endpoints",
		}
	}
	if IsPrivilegedOrgOrPlatformRole(effective.Role) {
		return &domain.GatewayError{
			StatusCode: http.StatusForbidden,
			Type:       domain.ErrorTypePermission,
			Code:       errCodeInsufficientPerms,
			Message:    fmt.Sprintf("team_admin cannot issue virtual keys with role %q", effective.Role),
		}
	}
	if s.validateTeamTargetUser != nil {
		if gwErr := s.validateTeamTargetUser(ctx, op, req.OrgID, effective.UserID); gwErr != nil {
			return gwErr
		}
	}
	if req.MaxBudgetMicros > 0 && s.enforceSelfServeBudget != nil {
		if gwErr := s.enforceSelfServeBudget(ctx, op, req.OrgID, req.TeamID, 0, req.MaxBudgetMicros); gwErr != nil {
			return gwErr
		}
	}
	return nil
}

func validateKeyNumericAndThrottle(req *domain.VirtualKey) error {
	if req.RotationIntervalSec < 0 {
		return &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: "invalid_rotation_interval", Message: "rotation_interval_sec cannot be negative"}
	}
	if req.SoftBudgetMicros < 0 {
		return &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: errCodeInvalidSoftBudget, Message: errMsgSoftBudgetNegative}
	}
	if req.MinPriorityRank < 0 {
		return &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: "invalid_min_priority_rank", Message: "min_priority_rank cannot be negative"}
	}
	return ValidateThrottleRequiresRateLimit(req.ThrottleOnBudgetExceeded, req.RPMLimit, req.TPMLimit)
}

// ListKeys returns either filtered paginated keys from KeyGovernanceRepository or
// the full org/team-filtered key slice for caller-side pagination.
func (s *KeyService) ListKeys(ctx context.Context, filter storage.VirtualKeyFilter) (keys []*domain.VirtualKey, total int, prePaginated bool, err error) {
	if s.governance != nil {
		keys, total, err = s.governance.ListVirtualKeysFiltered(ctx, filter)
		return keys, total, true, err
	}
	all, err := s.store.ListVirtualKeys(ctx, filter.OrgID)
	if err != nil {
		return nil, 0, false, err
	}
	if filter.TeamID != "" {
		filtered := make([]*domain.VirtualKey, 0)
		for _, k := range all {
			if k != nil && k.TeamID == filter.TeamID {
				filtered = append(filtered, k)
			}
		}
		all = filtered
	}
	return all, len(all), false, nil
}

// GetKeyByID retrieves a virtual key by ID.
func (s *KeyService) GetKeyByID(ctx context.Context, keyID string) (*domain.VirtualKey, error) {
	return s.store.GetVirtualKeyByID(ctx, keyID)
}

// RevokeKey revokes an already-authorized virtual key and records the audit diff.
func (s *KeyService) RevokeKey(ctx context.Context, op *domain.OperatorContext, vk *domain.VirtualKey) (string, error) {
	if gwErr := ValidateOperatorCanMutateTargetRole(op, vk.Role, "virtual key"); gwErr != nil {
		return "", gwErr
	}
	actorID := "master_admin"
	if op != nil && op.ActorID != "" {
		actorID = op.ActorID
	}
	if err := s.issuer.RevokeKeyWithActor(ctx, vk.ID, actorID); err != nil {
		return "", err
	}
	after, _ := s.store.GetVirtualKeyByID(ctx, vk.ID)
	if s.audit != nil {
		s.audit.AuditWithDiff(ctx, vk.OrgID, "virtual_key.revoked", "virtual_key", vk.ID, map[string]any{"revoked_by": actorID}, vk, after)
	}
	return actorID, nil
}
