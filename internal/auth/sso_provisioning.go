package auth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

const (
	masterAdminActorID              = "master_admin"
	defaultSSOOrgID                 = "org_default"
	errCodeSSOOrgInactive           = "organization_inactive"
	errCodeSSOUserLookupUnavailable = "user_lookup_unavailable"
	errCodeSSOTeamInactive          = "team_inactive"
	errCodeSSOUserProvUnavailable   = "user_provisioning_unavailable"
	errCodeSSOUserInactive          = "user_inactive"
	errCodeSSOSCIMDeprovisioned     = "scim_deprovisioned"
)

// SSOAuditRecorder persists SSO audit events.
type SSOAuditRecorder func(ctx context.Context, orgID, action, resource, resourceID string, details map[string]any)

// SSOAuditDiffRecorder persists SSO audit events with before/after diffs.
type SSOAuditDiffRecorder func(ctx context.Context, orgID, action, resource, resourceID string, details map[string]any, before, after any)

// SSOServiceConfig holds static SSO/CLI configuration parameters extracted from config.Auth.
type SSOServiceConfig struct {
	DefaultOrgID         string
	JITRequireMembership bool
	CLILoginDefaultTTL   time.Duration
	CLILoginMaxTTL       time.Duration
}

// SSOServiceDeps groups dependencies for SSOService.
type SSOServiceDeps struct {
	Store        SSOStore
	OIDCUser     storage.OIDCUserRepository
	OperatorSess storage.OperatorSessionRepository
	UserLookup   storage.UserLookupRepository
	LookupUser   func(ctx context.Context, userID string) (*domain.User, error)
	AuthSvc      *Service
	AuthResolver *AuthResolver
	SessionMgr   *SessionManager
	SSOMgr       *SSOProviderManager
	SSOState     *SSOStateStore
	CLILogin     *CLILoginStore
	Cfg          SSOServiceConfig
	Audit        SSOAuditRecorder
	AuditDiff    SSOAuditDiffRecorder
}

// SSOService orchestrates OIDC SSO login/callback flows, user resolution and JIT provisioning,
// operator session/logout management, and CLI device-approval virtual key issuance.
type SSOService struct {
	store        SSOStore
	oidcUser     storage.OIDCUserRepository
	operatorSess storage.OperatorSessionRepository
	userLookup   storage.UserLookupRepository
	lookupUser   func(ctx context.Context, userID string) (*domain.User, error)
	authSvc      *Service
	authResolver *AuthResolver
	sessionMgr   *SessionManager
	ssoMgr       *SSOProviderManager
	ssoState     *SSOStateStore
	cliLogin     *CLILoginStore
	cfg          SSOServiceConfig
	audit        SSOAuditRecorder
	auditDiff    SSOAuditDiffRecorder
}

// NewSSOService constructs an SSOService backed by the narrow SSOStore contract.
func NewSSOService(deps SSOServiceDeps) *SSOService {
	return &SSOService{
		store:        deps.Store,
		oidcUser:     deps.OIDCUser,
		operatorSess: deps.OperatorSess,
		userLookup:   deps.UserLookup,
		lookupUser:   deps.LookupUser,
		authSvc:      deps.AuthSvc,
		authResolver: deps.AuthResolver,
		sessionMgr:   deps.SessionMgr,
		ssoMgr:       deps.SSOMgr,
		ssoState:     deps.SSOState,
		cliLogin:     deps.CLILogin,
		cfg:          deps.Cfg,
		audit:        deps.Audit,
		auditDiff:    deps.AuditDiff,
	}
}

// Store returns the bound SSOStore for lazy wiring checks.
func (s *SSOService) Store() SSOStore {
	if s == nil {
		return nil
	}
	return s.store
}

// ResolveOrProvisionSSOUser resolves an existing user by OIDC claims, optionally JIT-provisions
// a new user or synchronizes role/team memberships on login, and enforces active/SCIM status.
func (s *SSOService) ResolveOrProvisionSSOUser(ctx context.Context, p *SSOProvider, claims *SSOIDTokenClaims) (*domain.User, error) {
	if s.store == nil {
		return nil, &domain.GatewayError{
			StatusCode: http.StatusServiceUnavailable,
			Type:       domain.ErrorTypeServer,
			Code:       "auth_repository_unavailable",
			Message:    "Identity repository is not configured",
		}
	}

	defaultOrgID := s.resolveDefaultOrgID(ctx, p, claims)
	orgID, orgErr := ResolveAuthorizedOrgID(claims.OrgID, defaultOrgID, p.AllowedOrgIDs(), p.AllowOrgClaim())
	if orgErr != nil {
		return nil, orgErr
	}
	if err := s.verifyActiveOrg(ctx, orgID, "Organization associated with this SSO login is inactive or does not exist"); err != nil {
		return nil, err
	}

	singleTrustedIssuer := s.isSingleTrustedIssuer()
	user, err := s.lookupSSOUserByClaims(ctx, orgID, claims, singleTrustedIssuer)
	if err != nil {
		return nil, err
	}

	mappedRole := ResolveMappedRole(
		claims.Role,
		claims.Groups,
		p.GroupRoleMappings(),
		p.RoleMappingStrategy(),
		p.DefaultRole(),
		p.AllowPrivilegedRoleClaims(),
	)
	mappedTeamID := ResolveMappedTeamID(claims.TeamIDs, claims.Groups, p.GroupTeamMappings(), p.DefaultTeamID())

	if user == nil {
		user, err = s.provisionJITUser(ctx, p, orgID, defaultOrgID, mappedRole, mappedTeamID, claims)
		if err != nil {
			return nil, err
		}
	} else if p.SyncRolesOnLogin() {
		user, err = s.syncExistingSSOUserOnLogin(ctx, p, orgID, mappedRole, mappedTeamID, claims, user)
		if err != nil {
			return nil, err
		}
	}

	if err := verifyUserActiveForLogin(user); err != nil {
		return nil, err
	}
	return user, nil
}

func (s *SSOService) resolveDefaultOrgID(ctx context.Context, p *SSOProvider, claims *SSOIDTokenClaims) string {
	defaultOrgID := p.DefaultOrgID()
	if defaultOrgID == "" {
		defaultOrgID = strings.TrimSpace(s.cfg.DefaultOrgID)
	}
	if defaultOrgID == "" && strings.TrimSpace(claims.OrgID) == "" && !p.AllowOrgClaim() && len(p.AllowedOrgIDs()) == 0 {
		if org, err := s.store.GetOrganization(ctx, defaultSSOOrgID); err == nil && org != nil && org.IsActive {
			defaultOrgID = org.ID
		}
	}
	return defaultOrgID
}

func (s *SSOService) verifyActiveOrg(ctx context.Context, orgID, errMsg string) error {
	org, err := s.store.GetOrganization(ctx, orgID)
	if err != nil || org == nil || !org.IsActive {
		return &domain.GatewayError{
			StatusCode: http.StatusForbidden,
			Type:       domain.ErrorTypePermission,
			Code:       errCodeSSOOrgInactive,
			Message:    errMsg,
		}
	}
	return nil
}

func (s *SSOService) isSingleTrustedIssuer() bool {
	return s.ssoMgr != nil && len(s.ssoMgr.ListProviders()) == 1 &&
		(s.authResolver == nil || s.authResolver.SingleJWTIssuer())
}

func (s *SSOService) lookupSSOUserByClaims(ctx context.Context, orgID string, claims *SSOIDTokenClaims, singleTrustedIssuer bool) (*domain.User, error) {
	if s.oidcUser != nil {
		return s.lookupViaOIDCRepo(ctx, orgID, claims, singleTrustedIssuer)
	}
	u, lookupErr := s.store.GetUserByOIDCSubject(ctx, claims.Subject)
	if lookupErr != nil && !errors.Is(lookupErr, storage.ErrNotFound) {
		return nil, userLookupUnavailableError()
	}
	if lookupErr == nil && u != nil && u.OrgID == orgID &&
		(u.OIDCIssuer == claims.Issuer || (u.OIDCIssuer == "" && singleTrustedIssuer)) {
		return u, nil
	}
	return nil, nil
}

func (s *SSOService) lookupViaOIDCRepo(ctx context.Context, orgID string, claims *SSOIDTokenClaims, singleTrustedIssuer bool) (*domain.User, error) {
	user, err := s.oidcUser.GetUserByOIDCIdentity(ctx, orgID, claims.Issuer, claims.Subject)
	if errors.Is(err, storage.ErrNotFound) && singleTrustedIssuer {
		user, err = s.oidcUser.GetUserByOIDCIdentity(ctx, orgID, "", claims.Subject)
	}
	if errors.Is(err, storage.ErrConflict) {
		return nil, &domain.GatewayError{
			StatusCode: http.StatusConflict,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "ambiguous_oidc_identity",
			Message:    "Multiple OIDC users share this subject without a bound issuer; contact an administrator to bind oidc_issuer",
		}
	}
	if err != nil && !errors.Is(err, storage.ErrNotFound) {
		return nil, userLookupUnavailableError()
	}
	return user, nil
}

func userLookupUnavailableError() *domain.GatewayError {
	return &domain.GatewayError{
		StatusCode: http.StatusServiceUnavailable,
		Type:       domain.ErrorTypeServer,
		Code:       errCodeSSOUserLookupUnavailable,
		Message:    "Unable to resolve SSO user identity",
		Retryable:  true,
	}
}

func (s *SSOService) provisionJITUser(
	ctx context.Context,
	p *SSOProvider,
	orgID, defaultOrgID string,
	mappedRole domain.Role,
	mappedTeamID string,
	claims *SSOIDTokenClaims,
) (*domain.User, error) {
	if !p.AutoRegister() {
		return nil, &domain.GatewayError{
			StatusCode:  http.StatusUnauthorized,
			Type:        domain.ErrorTypeAuthentication,
			Code:        "unknown_user",
			Message:     "No registered user matches the SSO identity",
			AuthFailure: true,
		}
	}
	if !CanJITProvisionOrg(orgID, defaultOrgID, p.AllowedOrgIDs(), p.AllowOrgClaim(), s.cfg.JITRequireMembership) {
		return nil, &domain.GatewayError{
			StatusCode: http.StatusForbidden,
			Type:       domain.ErrorTypePermission,
			Code:       "jit_org_membership_required",
			Message:    "JIT provisioning is not authorized for the target organization",
		}
	}
	if err := s.validateTargetTeam(
		ctx, orgID, mappedTeamID,
		http.StatusForbidden, "Default team associated with this SSO login was not found",
		"team_org_mismatch", "Default team does not belong to target organization",
		"Default team associated with this SSO login is inactive",
	); err != nil {
		return nil, err
	}

	jitUser := buildJITUser(orgID, mappedTeamID, mappedRole, claims)
	return s.persistJITUser(ctx, jitUser)
}

func (s *SSOService) validateTargetTeam(
	ctx context.Context,
	orgID, teamID string,
	notFoundStatus int,
	notFoundMsg, mismatchCode, mismatchMsg, inactiveMsg string,
) error {
	if teamID == "" {
		return nil
	}
	team, teamErr := s.store.GetTeam(ctx, teamID)
	if teamErr != nil || team == nil {
		errType := domain.ErrorTypePermission
		if notFoundStatus == http.StatusNotFound {
			errType = domain.ErrorTypeNotFound
		}
		return &domain.GatewayError{
			StatusCode: notFoundStatus,
			Type:       errType,
			Code:       "team_not_found",
			Message:    notFoundMsg,
		}
	}
	if team.OrgID != orgID {
		return &domain.GatewayError{
			StatusCode: http.StatusForbidden,
			Type:       domain.ErrorTypePermission,
			Code:       mismatchCode,
			Message:    mismatchMsg,
		}
	}
	if !team.IsActive {
		return &domain.GatewayError{
			StatusCode: http.StatusForbidden,
			Type:       domain.ErrorTypePermission,
			Code:       errCodeSSOTeamInactive,
			Message:    inactiveMsg,
		}
	}
	return nil
}

func buildJITUser(orgID, teamID string, mappedRole domain.Role, claims *SSOIDTokenClaims) *domain.User {
	email := strings.TrimSpace(claims.Email)
	if email == "" {
		email = fmt.Sprintf("%s@%s.%s.oidc.local",
			sanitizeSSOEmailPart(claims.Subject, "oidc-user"),
			sanitizeSSOEmailPart(claims.Issuer, "issuer"),
			sanitizeSSOEmailPart(orgID, "default"),
		)
	}
	name := strings.TrimSpace(claims.DisplayName)
	if name == "" {
		name = email
	}
	return &domain.User{
		OrgID:             orgID,
		TeamID:            teamID,
		Email:             email,
		Name:              name,
		Role:              mappedRole,
		OIDCIssuer:        claims.Issuer,
		OIDCSubject:       claims.Subject,
		BudgetResetPeriod: domain.BudgetResetMonthly,
		IsActive:          true,
		SCIMActive:        true,
	}
}

func (s *SSOService) persistJITUser(ctx context.Context, jitUser *domain.User) (*domain.User, error) {
	if s.oidcUser != nil {
		createdUser, _, jitErr := s.oidcUser.GetOrCreateUserByOIDCSubject(ctx, jitUser)
		if jitErr != nil {
			if errors.Is(jitErr, storage.ErrConflict) {
				return nil, &domain.GatewayError{
					StatusCode: http.StatusForbidden,
					Type:       domain.ErrorTypePermission,
					Code:       "user_provisioning_conflict",
					Message:    "User identity conflict during provisioning",
				}
			}
			return nil, &domain.GatewayError{
				StatusCode: http.StatusServiceUnavailable,
				Type:       domain.ErrorTypeServer,
				Code:       errCodeSSOUserProvUnavailable,
				Message:    "Unable to provision SSO user: " + jitErr.Error(),
				Retryable:  true,
			}
		}
		return createdUser, nil
	}
	if createErr := s.store.CreateUser(ctx, jitUser); createErr != nil {
		return nil, &domain.GatewayError{
			StatusCode: http.StatusServiceUnavailable,
			Type:       domain.ErrorTypeServer,
			Code:       errCodeSSOUserProvUnavailable,
			Message:    "Unable to provision SSO user: " + createErr.Error(),
			Retryable:  true,
		}
	}
	return jitUser, nil
}

func (s *SSOService) syncExistingSSOUserOnLogin(
	ctx context.Context,
	p *SSOProvider,
	orgID string,
	mappedRole domain.Role,
	mappedTeamID string,
	claims *SSOIDTokenClaims,
	user *domain.User,
) (*domain.User, error) {
	beforeUser := *user
	updatedUser := *user
	roleChanged := updatedUser.Role != mappedRole
	teamChanged := false
	if mappedTeamID != "" && mappedTeamID != updatedUser.TeamID {
		if team, teamErr := s.store.GetTeam(ctx, mappedTeamID); teamErr == nil && team != nil && team.OrgID == orgID && team.IsActive {
			updatedUser.TeamID = mappedTeamID
			teamChanged = true
		}
	}
	if roleChanged {
		updatedUser.Role = mappedRole
	}
	if !roleChanged && !teamChanged {
		return user, nil
	}
	if updateErr := s.store.UpdateUser(ctx, &updatedUser); updateErr != nil {
		return nil, &domain.GatewayError{
			StatusCode: http.StatusServiceUnavailable,
			Type:       domain.ErrorTypeServer,
			Code:       "sso_role_sync_failed",
			Message:    "Unable to synchronize SSO user role/team: " + updateErr.Error(),
			Retryable:  true,
		}
	}
	if roleChanged && s.sessionMgr != nil {
		_ = s.sessionMgr.RevokeAllUserSessions(ctx, updatedUser.ID)
	}
	if s.authSvc != nil {
		s.authSvc.InvalidateUserKeys(ctx, updatedUser.OrgID, updatedUser.ID)
	}
	s.recordAuditDiff(ctx, updatedUser.OrgID, "sso.role_synced", "user", updatedUser.ID, map[string]any{
		"provider":     p.ID(),
		"before_role":  beforeUser.Role,
		"after_role":   updatedUser.Role,
		"before_team":  beforeUser.TeamID,
		"after_team":   updatedUser.TeamID,
		"groups_count": len(claims.Groups),
	}, &beforeUser, &updatedUser)
	return &updatedUser, nil
}

func verifyUserActiveForLogin(user *domain.User) error {
	if !user.IsActive {
		return &domain.GatewayError{
			StatusCode: http.StatusForbidden,
			Type:       domain.ErrorTypePermission,
			Code:       errCodeSSOUserInactive,
			Message:    "User account is inactive",
		}
	}
	if !user.SCIMActive {
		return &domain.GatewayError{
			StatusCode: http.StatusForbidden,
			Type:       domain.ErrorTypePermission,
			Code:       errCodeSSOSCIMDeprovisioned,
			Message:    "User account has been deprovisioned via SCIM",
		}
	}
	return nil
}

func sanitizeSSOEmailPart(raw, fallback string) string {
	cleaned := strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			return r
		}
		return '-'
	}, strings.TrimSpace(raw))
	if cleaned == "" {
		return fallback
	}
	return cleaned
}

func (s *SSOService) recordAudit(ctx context.Context, orgID, action, resource, resourceID string, details map[string]any) {
	if s.audit != nil {
		s.audit(ctx, orgID, action, resource, resourceID, details)
	}
}

func (s *SSOService) recordAuditDiff(ctx context.Context, orgID, action, resource, resourceID string, details map[string]any, before, after any) {
	if s.auditDiff != nil {
		s.auditDiff(ctx, orgID, action, resource, resourceID, details, before, after)
	}
}
