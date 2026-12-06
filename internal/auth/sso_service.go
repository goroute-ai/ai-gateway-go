package auth

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
)

const (
	errCodeCLIUnavailable        = "cli_login_unavailable"
	errCodeCLINotFound           = "cli_login_not_found"
	errCodeCLIAlreadyCompleted   = "cli_login_already_completed"
	errCodeInsufficientPerms     = "insufficient_permissions"
	errCodeSessionMgrUnavailable = "session_manager_unavailable"
	errCodeCrossTeamDenied       = "cross_team_access_denied"
	errCodeCrossOrgDenied        = "cross_org_access_denied"
	errCodeSSOProviderNotFound   = "sso_provider_not_found"
	errCodeSSOUnauthenticated    = "unauthenticated"
	auditFieldKeyPrefix          = "key_prefix"
	msgCLINotFoundOrExpired      = "CLI login session was not found or has expired"
	msgCLIAlreadyCompleted       = "CLI login session has already been completed"
)

// SSOCallbackInput captures the validated parameters of an OIDC callback request.
type SSOCallbackInput struct {
	ProviderID string
	Code       string
	State      string
}

// SSOCallbackOutcome describes the completed SSO callback session and redirect metadata.
type SSOCallbackOutcome struct {
	ProviderID    string
	RedirectAfter string
	CLILoginID    string
	IsCLIApproval bool
	Token         string
	CSRFToken     string
	ExpiresAt     time.Time
	Operator      *domain.OperatorContext
	User          *domain.User
}

// SSOCallbackError carries redirect_after and error code alongside the underlying error
// so the HTTP layer can choose between an HTML error redirect and a JSON error response.
type SSOCallbackError struct {
	RedirectAfter string
	ErrCode       string
	Err           error
}

// Error returns the underlying error message.
func (e *SSOCallbackError) Error() string {
	if e == nil || e.Err == nil {
		return ""
	}
	return e.Err.Error()
}

// Unwrap exposes the underlying error for errors.Is/errors.AsType.
func (e *SSOCallbackError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// CLIStartResult summarizes a newly created CLI login session.
type CLIStartResult struct {
	LoginID         string
	UserCode        string
	VerificationURL string
	ExpiresIn       int
	Interval        int
}

// CLICompleteInput describes a POST /auth/cli/complete/{login_id} request payload.
type CLICompleteInput struct {
	UserCode      string   `json:"user_code,omitempty"`
	OrgID         string   `json:"org_id,omitempty"`
	TeamID        string   `json:"team_id,omitempty"`
	ProjectID     string   `json:"project_id,omitempty"`
	KeyName       string   `json:"key_name,omitempty"`
	AllowedModels []string `json:"allowed_models,omitempty"`
	TTLSeconds    int64    `json:"ttl_seconds,omitempty"`
}

// CLIRevokeResult summarizes a completed virtual-key self-revocation.
type CLIRevokeResult struct {
	KeyID     string
	KeyPrefix string
}

// MapUserRoleForControlPlane maps a domain user role to a Control Plane OperatorRole.
func (s *SSOService) MapUserRoleForControlPlane(role domain.Role) (domain.OperatorRole, bool) {
	if s != nil && s.authSvc != nil {
		return s.authSvc.MapDomainRoleToOperatorRole(role)
	}
	switch role {
	case domain.RolePlatformAdmin:
		return domain.OperatorRolePlatformAdmin, true
	case domain.RoleOrgAdmin:
		return domain.OperatorRoleOrgAdmin, true
	case domain.RoleOrgViewer:
		return domain.OperatorRoleOrgViewer, true
	case domain.RoleTeamAdmin:
		return domain.OperatorRoleTeamAdmin, true
	default:
		return "", false
	}
}

// ListProviders returns public metadata for all configured SSO providers.
func (s *SSOService) ListProviders() []SSOProviderPublicInfo {
	if s == nil || s.ssoMgr == nil {
		return []SSOProviderPublicInfo{}
	}
	return s.ssoMgr.ListProviders()
}

// ResolveLogoutContext resolves the SSO provider ID and optional OIDC id_token_hint for logout.
func (s *SSOService) ResolveLogoutContext(ctx context.Context, rawSessionToken, queryProvider string, op *domain.OperatorContext) (providerID, idTokenHint string) {
	if op != nil && op.SessionID != "" && s.operatorSess != nil {
		if sess, err := s.operatorSess.GetOperatorSession(ctx, op.SessionID); err == nil && sess != nil {
			providerID = strings.TrimSpace(sess.ProviderID)
			if s.sessionMgr != nil {
				idTokenHint = s.sessionMgr.DecryptIDTokenHint(sess)
			}
		}
	}
	if providerID == "" && s.sessionMgr != nil && rawSessionToken != "" {
		if claims, sess, err := s.sessionMgr.VerifySession(ctx, rawSessionToken); err == nil {
			providerID = extractVerifiedProviderID(claims, sess)
			if idTokenHint == "" && sess != nil {
				idTokenHint = s.sessionMgr.DecryptIDTokenHint(sess)
			}
		}
	}
	if providerID == "" {
		providerID = strings.TrimSpace(queryProvider)
	}
	return providerID, idTokenHint
}

func extractVerifiedProviderID(claims *SessionClaims, sess *domain.OperatorSession) string {
	if claims != nil && strings.TrimSpace(claims.ProviderID) != "" {
		return strings.TrimSpace(claims.ProviderID)
	}
	if sess != nil && strings.TrimSpace(sess.ProviderID) != "" {
		return strings.TrimSpace(sess.ProviderID)
	}
	return ""
}

// Logout revokes the active operator session, records an audit event, and builds an optional IdP end_session_url.
func (s *SSOService) Logout(ctx context.Context, rawSessionToken, queryProvider, baseURL string, op *domain.OperatorContext) (string, error) {
	providerID, idTokenHint := s.ResolveLogoutContext(ctx, rawSessionToken, queryProvider, op)

	if op != nil && op.SessionID != "" && s.sessionMgr != nil {
		expiresAt := time.Now().UTC().Add(s.sessionMgr.TTL())
		if err := s.sessionMgr.RevokeSession(ctx, op.SessionID, expiresAt); err != nil {
			return "", err
		}
		s.recordAudit(ctx, op.OrgID, "auth.logout", "operator_session", op.SessionID, map[string]any{
			"actor_id": op.ActorID,
			"provider": providerID,
		})
	}

	if providerID != "" && s.ssoMgr != nil {
		postLogoutRedirect := ""
		if baseURL != "" {
			postLogoutRedirect = baseURL + "/ui/"
		}
		if endSessionURL, err := s.ssoMgr.BuildEndSessionURL(ctx, providerID, idTokenHint, postLogoutRedirect); err == nil && endSessionURL != "" {
			return endSessionURL, nil
		}
	}
	return "", nil
}

// CurrentUser returns the domain.User record for op when available.
func (s *SSOService) CurrentUser(ctx context.Context, op *domain.OperatorContext) *domain.User {
	if op == nil || s.userLookup == nil || op.ActorID == "" || op.ActorID == masterAdminActorID {
		return nil
	}
	user, err := s.userLookup.GetUser(ctx, op.ActorID)
	if err != nil {
		return nil
	}
	return user
}

// StartSSOLogin validates redirect/CLI-login state and constructs the IdP authorization URL and CSRF state.
func (s *SSOService) StartSSOLogin(ctx context.Context, providerID, rawRedirectAfter, cliLoginID, baseURL string) (string, string, error) {
	if s.ssoMgr == nil || s.ssoState == nil {
		return "", "", &domain.GatewayError{
			StatusCode: http.StatusServiceUnavailable,
			Type:       domain.ErrorTypeServer,
			Code:       "sso_unavailable",
			Message:    "SSO authentication is not initialized",
		}
	}
	providerID = strings.TrimSpace(providerID)
	redirectAfter, err := ValidateSafeRedirectAfter(rawRedirectAfter)
	if err != nil {
		return "", "", &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "invalid_redirect_after",
			Message:    err.Error(),
		}
	}

	cliLoginID = strings.TrimSpace(cliLoginID)
	if cliLoginID != "" {
		if err := s.validateCLILoginForSSOStart(ctx, providerID, cliLoginID); err != nil {
			return "", "", err
		}
	}

	redirectURI := ""
	if baseURL != "" {
		redirectURI = baseURL + "/auth/sso/" + url.PathEscape(providerID) + "/callback"
	}
	return s.ssoMgr.BuildAuthorizationURL(ctx, providerID, redirectURI, redirectAfter, cliLoginID, s.ssoState)
}

func (s *SSOService) validateCLILoginForSSOStart(ctx context.Context, providerID, cliLoginID string) error {
	if s.cliLogin == nil {
		return &domain.GatewayError{
			StatusCode: http.StatusServiceUnavailable,
			Type:       domain.ErrorTypeServer,
			Code:       errCodeCLIUnavailable,
			Message:    "CLI login store is not initialized",
		}
	}
	cliSess, cliErr := s.cliLogin.Get(ctx, cliLoginID)
	if cliErr != nil {
		return &domain.GatewayError{
			StatusCode: http.StatusNotFound,
			Type:       domain.ErrorTypeNotFound,
			Code:       errCodeCLINotFound,
			Message:    msgCLINotFoundOrExpired,
		}
	}
	if cliSess.Status == CLILoginStatusCompleted {
		return &domain.GatewayError{
			StatusCode: http.StatusConflict,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       errCodeCLIAlreadyCompleted,
			Message:    msgCLIAlreadyCompleted,
		}
	}
	if cliSess.Provider != "" && !strings.EqualFold(cliSess.Provider, providerID) {
		return &domain.GatewayError{
			StatusCode: http.StatusForbidden,
			Type:       domain.ErrorTypePermission,
			Code:       "cli_login_provider_mismatch",
			Message:    "CLI login session is bound to a different SSO provider",
		}
	}
	return nil
}

// CompleteSSOCallback consumes state, exchanges the authorization code, resolves/provisions
// the user, and issues either a CLI approval session or a full Control Plane operator session.
func (s *SSOService) CompleteSSOCallback(ctx context.Context, input SSOCallbackInput) (*SSOCallbackOutcome, error) {
	authState, err := s.ssoState.Consume(ctx, input.State)
	if err != nil {
		return nil, &SSOCallbackError{
			ErrCode: "invalid_sso_state",
			Err: &domain.GatewayError{
				StatusCode:  http.StatusUnauthorized,
				Type:        domain.ErrorTypeAuthentication,
				Code:        "invalid_sso_state",
				Message:     "Invalid, expired, or already used SSO state",
				AuthFailure: true,
			},
		}
	}

	p, err := s.resolveCallbackProvider(input.ProviderID, authState)
	if err != nil {
		return nil, err
	}

	idClaims, err := s.ssoMgr.ExchangeAndVerify(
		ctx, p.ID(), input.Code,
		authState.RedirectURI, authState.CodeVerifier, authState.Nonce,
	)
	if err != nil {
		return nil, &SSOCallbackError{RedirectAfter: authState.RedirectAfter, ErrCode: "sso_exchange_failed", Err: err}
	}

	user, err := s.ResolveOrProvisionSSOUser(ctx, p, idClaims)
	if err != nil {
		return nil, &SSOCallbackError{RedirectAfter: authState.RedirectAfter, ErrCode: "sso_user_not_authorized", Err: err}
	}

	if authState.CLILoginID != "" && (user.Role == domain.RoleOrgViewer || user.Role == domain.RoleViewer) {
		return nil, &SSOCallbackError{
			RedirectAfter: authState.RedirectAfter,
			ErrCode:       errCodeInsufficientPerms,
			Err: &domain.GatewayError{
				StatusCode: http.StatusForbidden,
				Type:       domain.ErrorTypePermission,
				Code:       errCodeInsufficientPerms,
				Message:    "Read-only viewer accounts cannot approve CLI virtual key issuance",
			},
		}
	}

	return s.issueCallbackSession(ctx, p, authState, idClaims, user)
}

func (s *SSOService) resolveCallbackProvider(providerID string, authState *SSOAuthState) (*SSOProvider, error) {
	p, ok := s.ssoMgr.GetProvider(providerID)
	if !ok {
		return nil, &SSOCallbackError{
			RedirectAfter: authState.RedirectAfter,
			ErrCode:       errCodeSSOProviderNotFound,
			Err: &domain.GatewayError{
				StatusCode: http.StatusNotFound,
				Type:       domain.ErrorTypeNotFound,
				Code:       errCodeSSOProviderNotFound,
				Message:    fmt.Sprintf("SSO provider %q is not configured", providerID),
			},
		}
	}
	if authState.Provider != p.ID() {
		return nil, &SSOCallbackError{
			RedirectAfter: authState.RedirectAfter,
			ErrCode:       "sso_provider_mismatch",
			Err: &domain.GatewayError{
				StatusCode:  http.StatusUnauthorized,
				Type:        domain.ErrorTypeAuthentication,
				Code:        "sso_provider_mismatch",
				Message:     "SSO state does not match callback provider",
				AuthFailure: true,
			},
		}
	}
	return p, nil
}

func (s *SSOService) issueCallbackSession(
	ctx context.Context,
	p *SSOProvider,
	authState *SSOAuthState,
	idClaims *SSOIDTokenClaims,
	user *domain.User,
) (*SSOCallbackOutcome, error) {
	opRole, hasOpRole := s.MapUserRoleForControlPlane(user.Role)
	if !hasOpRole {
		return s.issueCLIApprovalCallbackSession(ctx, p, authState, idClaims, user)
	}
	if s.sessionMgr == nil {
		return nil, &domain.GatewayError{
			StatusCode: http.StatusServiceUnavailable,
			Type:       domain.ErrorTypeServer,
			Code:       errCodeSessionMgrUnavailable,
			Message:    "Session authentication is not initialized",
		}
	}
	issued, err := s.sessionMgr.IssueSessionWithOIDC(ctx, user.ID, user.OrgID, user.TeamID, p.ID(), idClaims.RawIDToken, opRole)
	if err != nil {
		return nil, err
	}
	s.recordAudit(ctx, user.OrgID, "auth.sso.login", "operator_session", issued.Session.ID, map[string]any{
		"user_id":  user.ID,
		"provider": p.ID(),
		"subject":  idClaims.Subject,
	})
	return &SSOCallbackOutcome{
		ProviderID:    p.ID(),
		RedirectAfter: authState.RedirectAfter,
		CLILoginID:    authState.CLILoginID,
		Token:         issued.Token,
		CSRFToken:     issued.CSRFToken,
		ExpiresAt:     issued.ExpiresAt,
		Operator: &domain.OperatorContext{
			ActorID:    user.ID,
			Role:       opRole,
			OrgID:      user.OrgID,
			TeamID:     user.TeamID,
			AuthMethod: "session",
			SessionID:  issued.Session.ID,
		},
		User: user,
	}, nil
}

func (s *SSOService) issueCLIApprovalCallbackSession(
	ctx context.Context,
	p *SSOProvider,
	authState *SSOAuthState,
	idClaims *SSOIDTokenClaims,
	user *domain.User,
) (*SSOCallbackOutcome, error) {
	if authState.CLILoginID == "" {
		return nil, &SSOCallbackError{
			RedirectAfter: authState.RedirectAfter,
			ErrCode:       errCodeInsufficientPerms,
			Err: &domain.GatewayError{
				StatusCode: http.StatusForbidden,
				Type:       domain.ErrorTypePermission,
				Code:       errCodeInsufficientPerms,
				Message:    "User role is not authorized for Control Plane access",
			},
		}
	}
	if s.sessionMgr == nil {
		return nil, &domain.GatewayError{
			StatusCode: http.StatusServiceUnavailable,
			Type:       domain.ErrorTypeServer,
			Code:       errCodeSessionMgrUnavailable,
			Message:    "Session authentication is not initialized",
		}
	}
	cliIssued, err := s.sessionMgr.IssueCLIApprovalSession(ctx, user.ID, user.OrgID, user.TeamID, p.ID(), idClaims.RawIDToken, user.Role)
	if err != nil {
		return nil, err
	}
	s.recordAudit(ctx, user.OrgID, "auth.sso.cli_approval_session", "cli_login", authState.CLILoginID, map[string]any{
		"user_id":  user.ID,
		"provider": p.ID(),
	})
	return &SSOCallbackOutcome{
		ProviderID:    p.ID(),
		RedirectAfter: authState.RedirectAfter,
		CLILoginID:    authState.CLILoginID,
		IsCLIApproval: true,
		Token:         cliIssued.Token,
		CSRFToken:     cliIssued.CSRFToken,
		ExpiresAt:     cliIssued.ExpiresAt,
		User:          user,
	}, nil
}

// StartCLILogin creates a pending CLI device-approval login session.
func (s *SSOService) StartCLILogin(ctx context.Context, rawProvider, baseURL string) (*CLIStartResult, error) {
	if s.cliLogin == nil {
		return nil, &domain.GatewayError{
			StatusCode: http.StatusServiceUnavailable,
			Type:       domain.ErrorTypeServer,
			Code:       errCodeCLIUnavailable,
			Message:    "CLI login flow is not initialized",
		}
	}
	providerID := strings.ToLower(strings.TrimSpace(rawProvider))
	if providerID != "" && s.ssoMgr != nil {
		if _, ok := s.ssoMgr.GetProvider(providerID); !ok {
			return nil, &domain.GatewayError{
				StatusCode: http.StatusNotFound,
				Type:       domain.ErrorTypeNotFound,
				Code:       errCodeSSOProviderNotFound,
				Message:    fmt.Sprintf("SSO provider %q is not configured", providerID),
			}
		}
	}
	if baseURL == "" {
		return nil, &domain.GatewayError{
			StatusCode: http.StatusServiceUnavailable,
			Type:       domain.ErrorTypeServer,
			Code:       "origin_unconfigured",
			Message:    "Configure server.public_base_url or server.allowed_hosts to enable CLI login verification URLs",
		}
	}
	sess, err := s.cliLogin.Start(ctx, providerID)
	if err != nil {
		return nil, err
	}

	verificationURL := baseURL + "/ui/cli?login_id=" + url.QueryEscape(sess.LoginID)
	if sess.Provider != "" {
		verificationURL += "&provider=" + url.QueryEscape(sess.Provider)
	}
	intervalSec := max(int(s.cliLogin.PollInterval().Seconds()), 1)
	return &CLIStartResult{
		LoginID:         sess.LoginID,
		UserCode:        sess.UserCode,
		VerificationURL: verificationURL,
		ExpiresIn:       int(s.cliLogin.TTL().Seconds()),
		Interval:        intervalSec,
	}, nil
}

// CompleteCLILogin verifies operator permissions, user_code confirmation, and org/team scope,
// then mints a scoped virtual API key and completes the pending CLI login session.
func (s *SSOService) CompleteCLILogin(ctx context.Context, op *domain.OperatorContext, loginID string, req CLICompleteInput) (*CLILoginSession, error) {
	if err := s.validateCLICompletePreconditions(op, loginID); err != nil {
		return nil, err
	}
	if err := s.verifyCLIUserCode(ctx, loginID, req.UserCode); err != nil {
		return nil, err
	}

	orgID := s.resolveCLICompleteOrgID(op, req.OrgID)
	teamID, err := authorizeCLICompleteScope(op, orgID, strings.TrimSpace(req.TeamID))
	if err != nil {
		return nil, err
	}

	userID := s.resolveCLICompleteUserID(ctx, op, orgID)
	completed, err := s.mintAndCompleteCLILogin(
		ctx, loginID, orgID, teamID, strings.TrimSpace(req.ProjectID),
		userID, strings.TrimSpace(req.KeyName), req.AllowedModels, req.TTLSeconds,
	)
	if err != nil {
		return nil, err
	}

	s.recordAudit(ctx, orgID, "auth.cli.complete", "cli_login", loginID, map[string]any{
		"actor_id":          op.ActorID,
		"team_id":           teamID,
		"key_id":            completed.KeyID,
		auditFieldKeyPrefix: completed.KeyPrefix,
	})
	return completed, nil
}

func (s *SSOService) validateCLICompletePreconditions(op *domain.OperatorContext, loginID string) error {
	if op == nil {
		return &domain.GatewayError{
			StatusCode: http.StatusUnauthorized,
			Type:       domain.ErrorTypeAuthentication,
			Code:       errCodeSSOUnauthenticated,
			Message:    "Authentication is required",
		}
	}
	if s.cliLogin == nil {
		return &domain.GatewayError{
			StatusCode: http.StatusServiceUnavailable,
			Type:       domain.ErrorTypeServer,
			Code:       errCodeCLIUnavailable,
			Message:    "CLI login flow is not initialized",
		}
	}
	if loginID == "" {
		return &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "missing_login_id",
			Message:    "login_id is required",
		}
	}
	if op.Role == domain.OperatorRoleOrgViewer || op.Role == domain.OperatorRole(domain.RoleViewer) {
		return &domain.GatewayError{
			StatusCode: http.StatusForbidden,
			Type:       domain.ErrorTypePermission,
			Code:       errCodeInsufficientPerms,
			Message:    "Read-only org_viewer operators cannot approve CLI virtual key issuance",
		}
	}
	return nil
}

func (s *SSOService) verifyCLIUserCode(ctx context.Context, loginID, rawUserCode string) error {
	cliSess, err := s.cliLogin.Get(ctx, loginID)
	if err != nil {
		return &domain.GatewayError{
			StatusCode: http.StatusNotFound,
			Type:       domain.ErrorTypeNotFound,
			Code:       errCodeCLINotFound,
			Message:    msgCLINotFoundOrExpired,
		}
	}
	providedCode := strings.ToUpper(strings.TrimSpace(rawUserCode))
	expectedCode := strings.ToUpper(strings.TrimSpace(cliSess.UserCode))
	if providedCode == "" {
		return &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "user_code_required",
			Message:    "user_code confirmation is required to approve CLI login",
		}
	}
	if len(providedCode) != len(expectedCode) || subtle.ConstantTimeCompare([]byte(providedCode), []byte(expectedCode)) != 1 {
		return &domain.GatewayError{
			StatusCode: http.StatusForbidden,
			Type:       domain.ErrorTypePermission,
			Code:       "invalid_user_code",
			Message:    "Provided user_code does not match the pending CLI login session",
		}
	}
	return nil
}

func (s *SSOService) resolveCLICompleteOrgID(op *domain.OperatorContext, reqOrgID string) string {
	orgID := strings.TrimSpace(reqOrgID)
	if orgID == "" {
		orgID = strings.TrimSpace(op.OrgID)
	}
	if orgID == "" {
		orgID = strings.TrimSpace(s.cfg.DefaultOrgID)
	}
	if orgID == "" {
		orgID = defaultSSOOrgID
	}
	return orgID
}

func authorizeCLICompleteScope(op *domain.OperatorContext, orgID, teamID string) (string, error) {
	if op.Role != domain.OperatorRolePlatformAdmin && orgID != op.OrgID {
		return "", &domain.GatewayError{
			StatusCode: http.StatusForbidden,
			Type:       domain.ErrorTypePermission,
			Code:       errCodeCrossOrgDenied,
			Message:    fmt.Sprintf("Operator in organization %q is not authorized to access organization %q", op.OrgID, orgID),
		}
	}
	if op.Role == domain.OperatorRoleTeamAdmin || op.SessionScope == SessionScopeCLIApproval {
		if teamID == "" {
			teamID = op.TeamID
		}
		if op.TeamID != "" && teamID != op.TeamID {
			return "", &domain.GatewayError{
				StatusCode: http.StatusForbidden,
				Type:       domain.ErrorTypePermission,
				Code:       errCodeCrossTeamDenied,
				Message:    fmt.Sprintf("Operator in team %q is not authorized to access team %q", op.TeamID, teamID),
			}
		}
		if op.Role == domain.OperatorRoleTeamAdmin && op.TeamID == "" {
			return "", &domain.GatewayError{
				StatusCode: http.StatusForbidden,
				Type:       domain.ErrorTypePermission,
				Code:       errCodeCrossTeamDenied,
				Message:    "Team administrator has no assigned team scope",
			}
		}
	}
	return teamID, nil
}

func (s *SSOService) resolveCLICompleteUserID(ctx context.Context, op *domain.OperatorContext, orgID string) string {
	if op.ActorID == "" || op.ActorID == masterAdminActorID || s.lookupUser == nil {
		return ""
	}
	u, err := s.lookupUser(ctx, op.ActorID)
	if err != nil || u == nil || u.OrgID != orgID {
		return ""
	}
	return u.ID
}

func (s *SSOService) mintAndCompleteCLILogin(
	ctx context.Context,
	loginID, orgID, teamID, projectID, userID, keyName string,
	allowedModels []string,
	ttlSeconds int64,
) (*CLILoginSession, error) {
	if s.cliLogin == nil || s.authSvc == nil {
		return nil, &domain.GatewayError{
			StatusCode: http.StatusServiceUnavailable,
			Type:       domain.ErrorTypeServer,
			Code:       errCodeCLIUnavailable,
			Message:    "CLI login service is not initialized",
		}
	}
	existing, err := s.cliLogin.Get(ctx, loginID)
	if err != nil {
		return nil, &domain.GatewayError{
			StatusCode: http.StatusNotFound,
			Type:       domain.ErrorTypeNotFound,
			Code:       errCodeCLINotFound,
			Message:    msgCLINotFoundOrExpired,
		}
	}
	if existing.Status == CLILoginStatusCompleted {
		return nil, &domain.GatewayError{
			StatusCode: http.StatusConflict,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       errCodeCLIAlreadyCompleted,
			Message:    msgCLIAlreadyCompleted,
		}
	}
	if err := s.verifyActiveOrg(ctx, orgID, "Target organization is inactive or does not exist"); err != nil {
		return nil, err
	}
	if err := s.validateTargetTeam(
		ctx, orgID, teamID,
		http.StatusNotFound, "Target team not found",
		errCodeCrossOrgDenied, "Target team does not belong to the selected organization",
		"Target team is inactive",
	); err != nil {
		return nil, err
	}

	vk, err := s.issueCLIVirtualKey(ctx, loginID, orgID, teamID, projectID, userID, keyName, allowedModels, ttlSeconds)
	if err != nil {
		return nil, err
	}
	return s.finalizeCLILoginCompletion(ctx, loginID, orgID, teamID, userID, vk)
}

func (s *SSOService) issueCLIVirtualKey(
	ctx context.Context,
	loginID, orgID, teamID, projectID, userID, keyName string,
	allowedModels []string,
	ttlSeconds int64,
) (*domain.VirtualKey, error) {
	if keyName == "" {
		keyName = "cli-" + loginID
	}
	defaultTTL := 24 * time.Hour
	maxTTL := 30 * 24 * time.Hour
	if s.cfg.CLILoginDefaultTTL > 0 {
		defaultTTL = s.cfg.CLILoginDefaultTTL
	}
	if s.cfg.CLILoginMaxTTL > 0 {
		maxTTL = s.cfg.CLILoginMaxTTL
	}
	effectiveTTL := defaultTTL
	if ttlSeconds > 0 {
		effectiveTTL = min(time.Duration(ttlSeconds)*time.Second, maxTTL)
	}
	expTime := time.Now().UTC().Add(effectiveTTL)
	return s.authSvc.IssueVirtualKey(ctx, &domain.VirtualKey{
		Name:          keyName,
		OrgID:         orgID,
		TeamID:        teamID,
		ProjectID:     projectID,
		UserID:        userID,
		Role:          domain.RoleDeveloper,
		KeyType:       domain.KeyTypeLLMAPI,
		AllowedModels: append([]string(nil), allowedModels...),
		ExpiresAt:     &expTime,
	})
}

func (s *SSOService) finalizeCLILoginCompletion(ctx context.Context, loginID, orgID, teamID, userID string, vk *domain.VirtualKey) (*CLILoginSession, error) {
	completed, err := s.cliLogin.Complete(ctx, loginID, orgID, teamID, userID, vk.ID, vk.KeyPrefix, vk.RawKey)
	if err == nil {
		return completed, nil
	}
	_ = s.authSvc.RevokeKey(ctx, vk.ID)
	if errors.Is(err, ErrCLILoginAlreadyCompleted) {
		return nil, &domain.GatewayError{
			StatusCode: http.StatusConflict,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       errCodeCLIAlreadyCompleted,
			Message:    msgCLIAlreadyCompleted,
		}
	}
	if errors.Is(err, ErrCLILoginNotFound) {
		return nil, &domain.GatewayError{
			StatusCode: http.StatusNotFound,
			Type:       domain.ErrorTypeNotFound,
			Code:       errCodeCLINotFound,
			Message:    msgCLINotFoundOrExpired,
		}
	}
	return nil, err
}

// RevokeCLIKey revokes the authenticated virtual API key itself.
func (s *SSOService) RevokeCLIKey(ctx context.Context, token, requestedKeyID string) (*CLIRevokeResult, error) {
	if s.authSvc == nil {
		return nil, &domain.GatewayError{
			StatusCode: http.StatusServiceUnavailable,
			Type:       domain.ErrorTypeServer,
			Code:       "auth_service_unavailable",
			Message:    "Authentication service is not initialized",
		}
	}
	idCtx, err := s.authSvc.AuthenticateVirtualKey(ctx, token)
	if err != nil {
		return nil, err
	}
	if idCtx.VirtualKeyID == "" {
		return nil, &domain.GatewayError{
			StatusCode: http.StatusForbidden,
			Type:       domain.ErrorTypePermission,
			Code:       "self_revoke_unsupported",
			Message:    "Only virtual API keys can invoke CLI self-revocation",
		}
	}
	if trimmed := strings.TrimSpace(requestedKeyID); trimmed != "" && trimmed != idCtx.VirtualKeyID {
		return nil, &domain.GatewayError{
			StatusCode: http.StatusForbidden,
			Type:       domain.ErrorTypePermission,
			Code:       "key_mismatch",
			Message:    "CLI self-revocation can only revoke the authenticated virtual key",
		}
	}

	actorID := idCtx.VirtualKeyID
	if idCtx.UserID != "" {
		actorID = idCtx.UserID
	}
	if err := s.authSvc.RevokeKeyWithActor(ctx, idCtx.VirtualKeyID, actorID); err != nil {
		return nil, err
	}
	s.recordAudit(ctx, idCtx.OrgID, "auth.cli.key_revoked", "virtual_key", idCtx.VirtualKeyID, map[string]any{
		"actor_id":          actorID,
		auditFieldKeyPrefix: idCtx.KeyPrefix,
	})
	return &CLIRevokeResult{
		KeyID:     idCtx.VirtualKeyID,
		KeyPrefix: idCtx.KeyPrefix,
	}, nil
}

// PollCLILogin polls a CLI login session for completion.
func (s *SSOService) PollCLILogin(ctx context.Context, loginID string) (*CLILoginPollResult, error) {
	if s.cliLogin == nil {
		return nil, &domain.GatewayError{
			StatusCode: http.StatusServiceUnavailable,
			Type:       domain.ErrorTypeServer,
			Code:       errCodeCLIUnavailable,
			Message:    "CLI login flow is not initialized",
		}
	}
	loginID = strings.TrimSpace(loginID)
	if loginID == "" {
		return nil, &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "missing_login_id",
			Message:    "login_id is required",
		}
	}
	res, err := s.cliLogin.Poll(ctx, loginID)
	if err != nil {
		if errors.Is(err, ErrCLILoginNotFound) {
			return nil, &domain.GatewayError{
				StatusCode: http.StatusNotFound,
				Type:       domain.ErrorTypeNotFound,
				Code:       errCodeCLINotFound,
				Message:    "CLI login session was not found, expired, or already consumed",
			}
		}
		return nil, err
	}
	return res, nil
}

// MapIDPErrorCode maps a raw OIDC/OAuth2 provider error query value onto a safe bounded code.
func MapIDPErrorCode(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "access_denied",
		"login_required",
		"interaction_required",
		"consent_required",
		"account_selection_required",
		"temporarily_unavailable",
		"server_error",
		"invalid_request",
		"unauthorized_client":
		return strings.ToLower(strings.TrimSpace(raw))
	default:
		return "sso_provider_error"
	}
}

// SanitizeLogString replaces control characters with spaces and caps the string length for logging.
func SanitizeLogString(raw string, maxLen int) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(raw) {
		if r < 0x20 || r == 0x7f {
			b.WriteByte(' ')
			continue
		}
		b.WriteRune(r)
		if maxLen > 0 && b.Len() >= maxLen {
			break
		}
	}
	return strings.TrimSpace(b.String())
}

// ValidateSafeRedirectAfter ensures redirect_after is either empty or a safe relative path starting with "/".
func ValidateSafeRedirectAfter(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	if strings.ContainsAny(trimmed, "\r\n\x00") {
		return "", errors.New("redirect_after contains invalid control characters")
	}
	if !strings.HasPrefix(trimmed, "/") || strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "/\\") {
		return "", errors.New("redirect_after must be a relative path starting with /")
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Scheme != "" || u.Host != "" {
		return "", errors.New("redirect_after must not specify a scheme or host")
	}
	return trimmed, nil
}

// BuildUICallbackErrorRedirect constructs a safe /ui redirect target carrying auth_error.
func BuildUICallbackErrorRedirect(redirectAfter, errCode string) string {
	safeCode := strings.TrimSpace(errCode)
	if safeCode == "" {
		safeCode = "sso_provider_error"
	}
	if clean, err := ValidateSafeRedirectAfter(redirectAfter); err == nil && strings.HasPrefix(clean, "/ui") {
		if u, pErr := url.Parse(clean); pErr == nil && u.Path != "" {
			q := u.Query()
			q.Set("auth_error", safeCode)
			u.RawQuery = q.Encode()
			u.Fragment = ""
			return u.String()
		}
	}
	return "/ui/?auth_error=" + url.QueryEscape(safeCode)
}

// SSOStateBindingDigest returns the SHA-256 hex digest bound in the browser SSO state cookie.
func SSOStateBindingDigest(state string) string {
	sum := sha256.Sum256([]byte("goroute:sso_state:" + state))
	return hex.EncodeToString(sum[:])
}
