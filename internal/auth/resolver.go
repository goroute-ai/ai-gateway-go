package auth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strings"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

// ResolverConfig configures unified Data Plane credential and identity resolution.
type ResolverConfig struct {
	Service                                *Service
	Repo                                   ResolverStore
	RBAC                                   *RBACEngine
	JWTVerifier                            *JWTVerifier
	Introspector                           *OAuthIntrospector
	EnableDataPlaneJWT                     bool
	DefaultOrgID                           string
	JITRequireMembership                   *bool
	IntrospectionAutoRegister              bool
	IntrospectionAllowUnverifiedEmail      bool
	IntrospectionAllowPrivilegedRoleClaims bool
	IntrospectionDefaultOrgID              string
	IntrospectionAllowedOrgIDs             []string
	IntrospectionAllowOrgClaim             bool
	IntrospectionDefaultTeamID             string
	IntrospectionDefaultRole               string
}

// EmbeddedAuthenticator optionally supplies an authenticated data-plane identity.
type EmbeddedAuthenticator func(context.Context, *http.Request) (*domain.IdentityContext, error)

// Resolver resolves Data Plane HTTP requests into a frozen domain.IdentityContext
// with an attached domain.Principal across Virtual API Keys, OIDC/JWT (with claim-to-key
// mapping and race-safe JIT user provisioning), and OAuth 2.0 token introspection / UserInfo.
type Resolver struct {
	embeddedAuth                           EmbeddedAuthenticator
	authSvc                                *Service
	repo                                   ResolverStore
	rbac                                   *RBACEngine
	jwtVerifier                            *JWTVerifier
	introspector                           *OAuthIntrospector
	enableDataPlaneJWT                     bool
	defaultOrgID                           string
	jitRequireMembership                   bool
	introspectionAutoRegister              bool
	introspectionAllowUnverifiedEmail      bool
	introspectionAllowPrivilegedRoleClaims bool
	introspectionDefaultOrgID              string
	introspectionAllowedOrgIDs             []string
	introspectionAllowOrgClaim             bool
	introspectionDefaultTeamID             string
	introspectionDefaultRole               string
}

// NewResolver constructs a unified Resolver from cfg.
func NewResolver(cfg ResolverConfig) *Resolver {
	repo := cfg.Repo
	if repo == nil && cfg.Service != nil {
		repo = cfg.Service.Repo()
	}
	jwtVerifier := cfg.JWTVerifier
	if jwtVerifier == nil && cfg.Service != nil {
		jwtVerifier = cfg.Service.JWTVerifier()
	}
	jitReq := true
	if cfg.JITRequireMembership != nil {
		jitReq = *cfg.JITRequireMembership
	}
	return &Resolver{
		authSvc:                                cfg.Service,
		repo:                                   repo,
		rbac:                                   cfg.RBAC,
		jwtVerifier:                            jwtVerifier,
		introspector:                           cfg.Introspector,
		enableDataPlaneJWT:                     cfg.EnableDataPlaneJWT,
		defaultOrgID:                           strings.TrimSpace(cfg.DefaultOrgID),
		jitRequireMembership:                   jitReq,
		introspectionAutoRegister:              cfg.IntrospectionAutoRegister,
		introspectionAllowUnverifiedEmail:      cfg.IntrospectionAllowUnverifiedEmail,
		introspectionAllowPrivilegedRoleClaims: cfg.IntrospectionAllowPrivilegedRoleClaims,
		introspectionDefaultOrgID:              strings.TrimSpace(cfg.IntrospectionDefaultOrgID),
		introspectionAllowedOrgIDs:             normalizeTrimmedSlice(cfg.IntrospectionAllowedOrgIDs),
		introspectionAllowOrgClaim:             cfg.IntrospectionAllowOrgClaim,
		introspectionDefaultTeamID:             strings.TrimSpace(cfg.IntrospectionDefaultTeamID),
		introspectionDefaultRole:               strings.TrimSpace(cfg.IntrospectionDefaultRole),
	}
}

// SetRBAC attaches an RBACEngine for dynamic access group rule projection during identity resolution.
func (r *Resolver) SetRBAC(rbac *RBACEngine) {
	if r != nil {
		r.rbac = rbac
	}
}

// JWTVerifier returns the JWTVerifier configured on this resolver, if any.
func (r *Resolver) JWTVerifier() *JWTVerifier {
	if r == nil {
		return nil
	}
	return r.jwtVerifier
}

// SingleJWTIssuer reports whether Data Plane JWT verification is disabled or bound to a single unambiguous issuer.
func (r *Resolver) SingleJWTIssuer() bool {
	if r == nil || r.jwtVerifier == nil || !r.jwtVerifier.Enabled() {
		return true
	}
	return r.jwtVerifier.SingleIdentityIssuer()
}

// ExtractorOptions returns the inbound credential extraction options for this resolver.
func (r *Resolver) ExtractorOptions() ExtractorOptions {
	if r == nil || r.authSvc == nil {
		return ExtractorOptions{}
	}
	return r.authSvc.ExtractorOptions()
}

// SetEmbeddedAuthenticator configures an SDK hook before the server starts
// serving requests. A nil identity and nil error defer to built-in auth.
func (r *Resolver) SetEmbeddedAuthenticator(authenticator EmbeddedAuthenticator) {
	r.embeddedAuth = authenticator
}

// ResolveRequest authenticates an inbound Data Plane HTTP request and returns a frozen
// IdentityContext carrying tenant budgets, rate limits, model allowlists, and Principal.
func (r *Resolver) ResolveRequest(ctx context.Context, req *http.Request) (*domain.IdentityContext, error) {
	if r == nil {
		return nil, &domain.GatewayError{
			StatusCode: http.StatusUnauthorized,
			Type:       domain.ErrorTypeAuthentication,
			Code:       "unauthenticated",
			Message:    "Authentication resolver is not configured",
		}
	}

	if identity, handled, err := r.resolveEmbeddedIdentity(ctx, req); handled {
		return identity, err
	}

	cred, err := ExtractCredentials(req, r.ExtractorOptions())
	if err != nil {
		return nil, err
	}

	idCtx, err := r.resolveExtractedCredential(ctx, cred)
	if err != nil {
		return nil, err
	}
	if r.rbac != nil && idCtx != nil {
		idCtx = r.rbac.EnrichIdentityWithAccessRules(ctx, idCtx)
	}
	return idCtx, nil
}

func (r *Resolver) resolveEmbeddedIdentity(ctx context.Context, req *http.Request) (*domain.IdentityContext, bool, error) {
	if r.embeddedAuth == nil {
		return nil, false, nil
	}
	identity, err := r.embeddedAuth(ctx, req)
	if err != nil {
		return nil, true, err
	}
	if identity == nil {
		return nil, false, nil
	}
	org, err := r.repo.GetOrganization(ctx, identity.OrgID)
	if err != nil || org == nil || !org.IsActive {
		return nil, true, &domain.GatewayError{
			StatusCode: http.StatusForbidden,
			Type:       domain.ErrorTypePermission,
			Code:       errCodeSSOOrgInactive,
			Message:    "Custom auth must resolve to an active organization",
		}
	}
	clone := *identity
	if len(clone.AllowedEndpoints) == 0 {
		clone.AllowedEndpoints = []string{"*"}
	}
	if clone.OrgMaxBudgetMicros == 0 {
		clone.OrgMaxBudgetMicros = org.MaxBudgetMicros
		clone.OrgTempBudgetIncreaseMicros = org.TempBudgetIncreaseMicros
		clone.OrgTempBudgetExpiresAt = org.TempBudgetExpiresAt
		clone.OrgSoftBudgetMicros = org.SoftBudgetMicros
		clone.OrgThrottleOnBudgetExceeded = org.ThrottleOnBudgetExceeded
		clone.OrgBudgetFallbacks = domain.CloneBudgetFallbacks(org.BudgetFallbacks)
		clone.OrgSpentMicros = org.SpentMicros
	}
	if clone.OrgRPMLimit == 0 {
		clone.OrgRPMLimit = org.RPMLimit
	}
	if clone.OrgTPMLimit == 0 {
		clone.OrgTPMLimit = org.TPMLimit
	}
	if clone.OrgMaxConcurrent == 0 {
		clone.OrgMaxConcurrent = org.MaxConcurrentRequests
	}
	identity = &clone
	if r.rbac != nil {
		identity = r.rbac.EnrichIdentityWithAccessRules(ctx, identity)
	}
	return identity, true, nil
}

func (r *Resolver) resolveExtractedCredential(ctx context.Context, cred ExtractedCredentials) (*domain.IdentityContext, error) {
	token := strings.TrimSpace(cred.Token)
	if token == "" {
		if r.authSvc != nil {
			return r.authSvc.AuthenticateVirtualKey(ctx, "")
		}
		return nil, &domain.GatewayError{
			StatusCode: http.StatusUnauthorized,
			Type:       domain.ErrorTypeAuthentication,
			Code:       "missing_api_key",
			Message:    "Missing Authorization Bearer token",
		}
	}

	isMasterFallback := r.authSvc != nil && r.authSvc.AllowMasterKeyDataPlane() && r.authSvc.ValidateAdminKey(token)
	if cred.Source != CredentialSourceBearer || strings.HasPrefix(token, "sk-gw-") || isMasterFallback {
		return r.authenticateVirtualKeyWithPrincipal(ctx, token)
	}
	if strings.Count(token, ".") == 2 {
		if !r.enableDataPlaneJWT {
			// Fail closed when EnableDataPlaneJWT is false.
			return nil, invalidAPIKeyError()
		}
		return r.resolveJWTBearer(ctx, token)
	}
	if r.introspector != nil && r.introspector.Enabled() {
		return r.resolveIntrospectedBearer(ctx, token)
	}
	return r.authenticateVirtualKeyWithPrincipal(ctx, token)
}

func (r *Resolver) authenticateVirtualKeyWithPrincipal(ctx context.Context, rawToken string) (*domain.IdentityContext, error) {
	if r.authSvc == nil {
		return nil, invalidAPIKeyError()
	}
	idCtx, err := r.authSvc.AuthenticateVirtualKey(ctx, rawToken)
	if err != nil {
		return nil, err
	}
	cp := *idCtx
	if cp.Principal == nil {
		cp.Principal = &domain.Principal{
			AuthMethod:    "virtual_key",
			PrincipalType: "virtual_key",
			Subject:       cp.VirtualKeyID,
		}
	}
	return &cp, nil
}

func (r *Resolver) resolveJWTBearer(ctx context.Context, rawToken string) (*domain.IdentityContext, error) {
	if r.jwtVerifier == nil || !r.jwtVerifier.Enabled() {
		return nil, &domain.GatewayError{
			StatusCode:  http.StatusUnauthorized,
			Type:        domain.ErrorTypeAuthentication,
			Code:        "invalid_token",
			Message:     "JWT verification is not configured",
			AuthFailure: true,
		}
	}

	claims, err := r.jwtVerifier.Verify(ctx, rawToken)
	if err != nil {
		return nil, &domain.GatewayError{
			StatusCode:  http.StatusUnauthorized,
			Type:        domain.ErrorTypeAuthentication,
			Code:        "invalid_token",
			Message:     "Invalid or expired JWT: " + err.Error(),
			AuthFailure: true,
		}
	}

	ov := r.jwtVerifier.VerifierForIssuer(claims.Issuer)
	effectiveIssuer := strings.TrimSpace(claims.Issuer)
	if ov != nil && strings.TrimSpace(ov.Issuer()) != "" {
		effectiveIssuer = ov.Issuer()
	}

	principal := &domain.Principal{
		AuthMethod:    "jwt",
		PrincipalType: "user",
		Issuer:        effectiveIssuer,
		Subject:       claims.Subject,
		Email:         claims.Email,
		RawClaims:     cloneClaimsMap(claims.RawClaims),
	}

	var (
		issuerDefaultOrgID   string
		issuerAllowedOrgIDs  []string
		issuerAllowOrgClaim  bool
		autoRegister         bool
		allowUnverifiedEmail bool
		allowPrivilegedRoles bool
		defaultTeamID        string
		defaultRole          string
		roleMappingStrategy  string
		groupRoleMappings    []GroupRoleMappingRule
		groupTeamMappings    map[string]string
	)
	if ov != nil {
		issuerDefaultOrgID = ov.DefaultOrgID()
		issuerAllowedOrgIDs = ov.AllowedOrgIDs()
		issuerAllowOrgClaim = ov.AllowOrgClaim()
		autoRegister = ov.AutoRegister()
		allowUnverifiedEmail = ov.AllowUnverifiedEmail()
		allowPrivilegedRoles = ov.AllowPrivilegedRoleClaims()
		defaultTeamID = ov.DefaultTeamID()
		defaultRole = ov.DefaultRole()
		groupRoleMappings = ov.GroupRoleMappings()
		roleMappingStrategy = ov.RoleMappingStrategy()
		groupTeamMappings = ov.GroupTeamMappings()
	}
	if issuerDefaultOrgID == "" && r.jwtVerifier.SingleIdentityIssuer() {
		issuerDefaultOrgID = r.defaultOrgID
	}

	orgID, orgErr := ResolveAuthorizedOrgID(claims.OrgID, issuerDefaultOrgID, issuerAllowedOrgIDs, issuerAllowOrgClaim)
	if orgErr != nil {
		return nil, orgErr
	}

	if mappedCtx, found, mapErr := r.resolveJWTMappedKey(ctx, orgID, effectiveIssuer, claims, principal); mapErr != nil {
		return nil, mapErr
	} else if found {
		return mappedCtx, nil
	}

	var claimTeamID string
	if len(claims.TeamIDs) > 0 {
		claimTeamID = strings.TrimSpace(claims.TeamIDs[0])
	}

	resolvedRole := ResolveMappedRole(claims.Role, claims.Groups, groupRoleMappings, roleMappingStrategy, defaultRole, allowPrivilegedRoles)
	mappedTeamID := ResolveMappedTeamID(claims.TeamIDs, claims.Groups, groupTeamMappings, "")
	if mappedTeamID != "" {
		claimTeamID = mappedTeamID
	}

	return r.resolveOrProvisionUser(ctx, userResolutionParams{
		orgID:                     orgID,
		issuerDefaultOrgID:        issuerDefaultOrgID,
		issuerAllowedOrgIDs:       issuerAllowedOrgIDs,
		issuerAllowOrgClaim:       issuerAllowOrgClaim,
		jwt:                       true,
		issuer:                    effectiveIssuer,
		subject:                   claims.Subject,
		email:                     claims.Email,
		emailVerified:             claims.EmailVerified,
		allowUnverifiedEmail:      allowUnverifiedEmail,
		allowPrivilegedRoleClaims: allowPrivilegedRoles,
		displayName:               extractRawDisplayName(claims.RawClaims, claims.Email, claims.Subject),
		claimTeamID:               claimTeamID,
		claimRole:                 claims.Role,
		resolvedRole:              resolvedRole,
		autoRegister:              autoRegister,
		defaultTeamID:             defaultTeamID,
		defaultRole:               defaultRole,
		principal:                 principal,
	})
}

func (r *Resolver) resolveJWTMappedKey(
	ctx context.Context,
	orgID, effectiveIssuer string,
	claims *JWTClaims,
	principal *domain.Principal,
) (*domain.IdentityContext, bool, error) {
	mappingRepo, ok := r.repo.(storage.JWTMappingRepository)
	if !ok || mappingRepo == nil {
		return nil, false, nil
	}
	mapping, found, err := r.findJWTKeyMapping(ctx, mappingRepo, orgID, effectiveIssuer, claims)
	if err != nil {
		return nil, false, &domain.GatewayError{
			StatusCode: http.StatusServiceUnavailable,
			Type:       domain.ErrorTypeServer,
			Code:       "jwt_mapping_lookup_failed",
			Message:    "Unable to resolve JWT key mapping",
			Retryable:  true,
		}
	}
	if !found || mapping == nil {
		return nil, false, nil
	}
	if r.authSvc == nil {
		return nil, false, invalidAPIKeyError()
	}
	vkCtx, err := r.authSvc.AuthenticateVirtualKeyByID(ctx, mapping.VirtualKeyID)
	if err != nil {
		return nil, false, err
	}
	if mapping.OrgID != orgID || vkCtx.OrgID != orgID {
		return nil, false, &domain.GatewayError{
			StatusCode: http.StatusForbidden,
			Type:       domain.ErrorTypePermission,
			Code:       errCodeCrossOrgDenied,
			Message:    "JWT key mapping organization does not match token or target virtual key organization",
		}
	}
	out := *vkCtx
	mappedPrincipal := *principal
	mappedPrincipal.PrincipalType = "virtual_key"
	out.Principal = &mappedPrincipal
	return &out, true, nil
}

type claimPair struct {
	name  string
	value string
}

func (r *Resolver) findJWTKeyMapping(ctx context.Context, repo storage.JWTMappingRepository, orgID, issuer string, claims *JWTClaims) (*domain.JWTKeyMapping, bool, error) {
	orgID = strings.TrimSpace(orgID)
	if orgID == "" || issuer == "" || claims == nil {
		return nil, false, nil
	}

	candidates := collectJWTClaimCandidates(claims)
	for _, c := range candidates {
		mapping, err := repo.ResolveJWTKeyMapping(ctx, orgID, issuer, c.name, c.value)
		if err == nil && mapping != nil {
			return mapping, true, nil
		}
		if err != nil && !errors.Is(err, storage.ErrNotFound) {
			return nil, false, err
		}
	}
	return nil, false, nil
}

func collectJWTClaimCandidates(claims *JWTClaims) []claimPair {
	var out []claimPair
	seen := make(map[claimPair]struct{})
	add := func(name, val string) {
		name = strings.TrimSpace(name)
		val = strings.TrimSpace(val)
		if name == "" || val == "" {
			return
		}
		p := claimPair{name: name, value: val}
		if _, dup := seen[p]; dup {
			return
		}
		seen[p] = struct{}{}
		out = append(out, p)
	}

	add("sub", claims.Subject)
	add("email", claims.Email)
	add("role", claims.Role)
	add("org_id", claims.OrgID)
	for _, tid := range claims.TeamIDs {
		add("team_ids", tid)
	}

	if len(claims.RawClaims) > 0 {
		keys := make([]string, 0, len(claims.RawClaims))
		for k := range claims.RawClaims {
			switch k {
			case "exp", "nbf", "iat", "jti", "iss":
				continue
			default:
				keys = append(keys, k)
			}
		}
		sort.Strings(keys)
		for _, k := range keys {
			rawVal := claims.RawClaims[k]
			switch v := rawVal.(type) {
			case string:
				add(k, v)
			case []string:
				for _, item := range v {
					add(k, item)
				}
			case []any:
				for _, item := range v {
					if s, ok := item.(string); ok {
						add(k, s)
					}
				}
			}
		}
	}

	return out
}

func (r *Resolver) resolveIntrospectedBearer(ctx context.Context, rawToken string) (*domain.IdentityContext, error) {
	res, err := r.introspector.Introspect(ctx, rawToken)
	if err != nil {
		return nil, err
	}
	subject := strings.TrimSpace(res.Subject)
	if subject == "" {
		subject = strings.TrimSpace(res.UserID)
	}
	email := strings.TrimSpace(res.Email)
	if subject == "" && email == "" {
		return nil, invalidIntrospectionTokenError("Introspected token has no subject or email")
	}

	introDefaultOrgID := r.introspectionDefaultOrgID
	if introDefaultOrgID == "" {
		introDefaultOrgID = r.defaultOrgID
	}
	orgID, orgErr := ResolveAuthorizedOrgID(res.OrgID, introDefaultOrgID, r.introspectionAllowedOrgIDs, r.introspectionAllowOrgClaim)
	if orgErr != nil {
		return nil, orgErr
	}

	principal := &domain.Principal{
		AuthMethod:    "introspection",
		PrincipalType: "user",
		Issuer:        strings.TrimSpace(res.Issuer),
		Subject:       subject,
		Email:         email,
		RawClaims:     cloneClaimsMap(res.Claims),
	}

	return r.resolveOrProvisionUser(ctx, userResolutionParams{
		orgID:                     orgID,
		issuerDefaultOrgID:        introDefaultOrgID,
		issuerAllowedOrgIDs:       r.introspectionAllowedOrgIDs,
		issuerAllowOrgClaim:       r.introspectionAllowOrgClaim,
		subject:                   subject,
		email:                     email,
		emailVerified:             res.EmailVerified,
		allowUnverifiedEmail:      r.introspectionAllowUnverifiedEmail,
		allowPrivilegedRoleClaims: r.introspectionAllowPrivilegedRoleClaims,
		displayName:               extractRawDisplayName(res.Claims, email, subject),
		claimTeamID:               strings.TrimSpace(res.TeamID),
		claimRole:                 strings.TrimSpace(res.Role),
		autoRegister:              r.introspectionAutoRegister,
		defaultTeamID:             r.introspectionDefaultTeamID,
		defaultRole:               r.introspectionDefaultRole,
		principal:                 principal,
	})
}

func (r *Resolver) resolveMemberTeamIDOverride(ctx context.Context, orgID string, user *domain.User, requestedTeamID string) (string, error) {
	requestedTeamID = strings.TrimSpace(requestedTeamID)
	if user == nil {
		return "", nil
	}
	pmRepo, hasPM := r.repo.(storage.ProjectAndMembershipRepository)
	if requestedTeamID != "" && requestedTeamID != user.TeamID {
		if !hasPM || pmRepo == nil {
			return "", &domain.GatewayError{
				StatusCode: http.StatusForbidden,
				Type:       domain.ErrorTypePermission,
				Code:       "team_membership_required",
				Message:    "User is not a verified member of the requested team",
			}
		}
		m, err := pmRepo.GetTeamMembership(ctx, requestedTeamID, user.ID)
		if err != nil {
			if errors.Is(err, storage.ErrNotFound) {
				return "", &domain.GatewayError{
					StatusCode: http.StatusForbidden,
					Type:       domain.ErrorTypePermission,
					Code:       "team_membership_required",
					Message:    "User is not a verified member of the requested team",
				}
			}
			return "", &domain.GatewayError{
				StatusCode: http.StatusServiceUnavailable,
				Type:       domain.ErrorTypeServer,
				Code:       errCodeTeamMembershipUnavailable,
				Message:    "Unable to verify team membership",
				Retryable:  true,
			}
		}
		if m == nil || m.OrgID != orgID {
			return "", &domain.GatewayError{
				StatusCode: http.StatusForbidden,
				Type:       domain.ErrorTypePermission,
				Code:       "team_membership_required",
				Message:    "User is not a verified member of the requested team",
			}
		}
		return requestedTeamID, nil
	}
	if user.TeamID == "" && requestedTeamID == "" && hasPM && pmRepo != nil {
		ms, err := pmRepo.ListTeamMemberships(ctx, orgID, "", user.ID)
		if err != nil && !errors.Is(err, storage.ErrNotFound) {
			return "", &domain.GatewayError{
				StatusCode: http.StatusServiceUnavailable,
				Type:       domain.ErrorTypeServer,
				Code:       errCodeTeamMembershipUnavailable,
				Message:    "Unable to resolve user team memberships",
				Retryable:  true,
			}
		}
		if len(ms) > 0 {
			return ms[0].TeamID, nil
		}
	}
	return "", nil
}

type userResolutionParams struct {
	jwt                       bool
	issuer                    string
	orgID                     string
	issuerDefaultOrgID        string
	issuerAllowedOrgIDs       []string
	issuerAllowOrgClaim       bool
	subject                   string
	email                     string
	emailVerified             bool
	allowUnverifiedEmail      bool
	allowPrivilegedRoleClaims bool
	displayName               string
	claimTeamID               string
	claimRole                 string
	resolvedRole              domain.Role
	autoRegister              bool
	defaultTeamID             string
	defaultRole               string
	principal                 *domain.Principal
}

func (r *Resolver) resolveOrProvisionUser(ctx context.Context, p userResolutionParams) (*domain.IdentityContext, error) {
	if r.repo == nil {
		return nil, &domain.GatewayError{
			StatusCode: http.StatusServiceUnavailable,
			Type:       domain.ErrorTypeServer,
			Code:       "auth_repository_unavailable",
			Message:    "Identity repository is not configured",
		}
	}
	if strings.TrimSpace(p.orgID) == "" {
		return nil, &domain.GatewayError{
			StatusCode: http.StatusUnauthorized,
			Type:       domain.ErrorTypeAuthentication,
			Code:       "missing_org_id",
			Message:    "Organization could not be determined for authenticated principal",
		}
	}

	org, err := r.repo.GetOrganization(ctx, p.orgID)
	if err != nil || org == nil || !org.IsActive {
		return nil, &domain.GatewayError{
			StatusCode: http.StatusForbidden,
			Type:       domain.ErrorTypePermission,
			Code:       "organization_inactive",
			Message:    "Organization associated with this principal is inactive or does not exist",
		}
	}

	user, err := r.lookupExistingUser(ctx, p)
	if err != nil {
		return nil, err
	}
	if user == nil {
		user, err = r.provisionJITUser(ctx, p)
		if err != nil {
			return nil, err
		}
	}

	if !user.IsActive {
		return nil, &domain.GatewayError{
			StatusCode: http.StatusForbidden,
			Type:       domain.ErrorTypePermission,
			Code:       "user_inactive",
			Message:    "User account is inactive",
		}
	}
	if !user.SCIMActive {
		return nil, &domain.GatewayError{
			StatusCode: http.StatusForbidden,
			Type:       domain.ErrorTypePermission,
			Code:       "scim_deprovisioned",
			Message:    "User account has been deprovisioned via SCIM",
		}
	}

	teamIDOverride, teamErr := r.resolveMemberTeamIDOverride(ctx, org.ID, user, p.claimTeamID)
	if teamErr != nil {
		return nil, teamErr
	}
	return r.projectUserIdentity(ctx, org, user, p.principal, teamIDOverride)
}

func (r *Resolver) lookupExistingUser(ctx context.Context, p userResolutionParams) (*domain.User, error) {
	if p.subject != "" {
		user, err := r.lookupExistingUserBySubject(ctx, p)
		if err != nil || user != nil {
			return user, err
		}
	}
	if p.email != "" && !p.jwt && (p.emailVerified || p.allowUnverifiedEmail) {
		return r.lookupExistingUserByEmail(ctx, p)
	}
	return nil, nil
}

func (r *Resolver) lookupExistingUserBySubject(ctx context.Context, p userResolutionParams) (*domain.User, error) {
	var (
		user *domain.User
		err  error
	)
	if p.jwt {
		user, err = lookupJWTUser(ctx, r.repo, r.jwtVerifier, p.orgID, p.orgID, p.issuer, p.subject)
	} else {
		user, err = r.lookupUserByOrgAndSubject(ctx, p.orgID, p.subject)
	}
	if err == nil || errors.Is(err, storage.ErrNotFound) {
		return user, nil
	}
	if errors.Is(err, storage.ErrConflict) {
		return nil, &domain.GatewayError{
			StatusCode: http.StatusConflict,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "ambiguous_oidc_identity",
			Message:    "Multiple OIDC users share this subject without a bound issuer; contact an administrator to bind oidc_issuer",
		}
	}
	return nil, &domain.GatewayError{
		StatusCode: http.StatusServiceUnavailable,
		Type:       domain.ErrorTypeServer,
		Code:       errCodeSSOUserLookupUnavailable,
		Message:    "Unable to resolve user identity",
		Retryable:  true,
	}
}

func (r *Resolver) lookupExistingUserByEmail(ctx context.Context, p userResolutionParams) (*domain.User, error) {
	candidate, emailErr := r.lookupUserByOrgAndEmail(ctx, p.orgID, p.email)
	if emailErr != nil && !errors.Is(emailErr, storage.ErrNotFound) {
		if gwErr, ok := errors.AsType[*domain.GatewayError](emailErr); ok {
			return nil, gwErr
		}
		return nil, &domain.GatewayError{
			StatusCode: http.StatusServiceUnavailable,
			Type:       domain.ErrorTypeServer,
			Code:       errCodeSSOUserLookupUnavailable,
			Message:    "Unable to resolve user identity by email",
			Retryable:  true,
		}
	}
	if candidate == nil {
		return nil, nil
	}
	if candidate.OIDCIssuer != "" || (candidate.OIDCSubject != "" && p.subject != "" && candidate.OIDCSubject != p.subject) {
		return nil, &domain.GatewayError{
			StatusCode:  http.StatusUnauthorized,
			Type:        domain.ErrorTypeAuthentication,
			Code:        "subject_mismatch",
			Message:     "Authenticated subject does not match registered user OIDC identity",
			AuthFailure: true,
		}
	}
	return candidate, nil
}

func (r *Resolver) provisionJITUser(ctx context.Context, p userResolutionParams) (*domain.User, error) {
	if !p.autoRegister {
		return nil, &domain.GatewayError{
			StatusCode:  http.StatusUnauthorized,
			Type:        domain.ErrorTypeAuthentication,
			Code:        "unknown_user",
			Message:     "No registered user matches the authenticated principal",
			AuthFailure: true,
		}
	}
	if !CanJITProvisionOrg(p.orgID, p.issuerDefaultOrgID, p.issuerAllowedOrgIDs, p.issuerAllowOrgClaim, r.jitRequireMembership) {
		return nil, &domain.GatewayError{
			StatusCode: http.StatusForbidden,
			Type:       domain.ErrorTypePermission,
			Code:       "jit_org_membership_required",
			Message:    "JIT provisioning is not authorized for the target organization",
		}
	}

	teamID := firstNonEmpty(p.claimTeamID, p.defaultTeamID)
	if teamID != "" {
		if _, teamErr := r.validateOrgTeam(ctx, p.orgID, teamID); teamErr != nil {
			return nil, teamErr
		}
	}

	jitUser := buildResolverJITUser(p, teamID)
	if oidcRepo, ok := r.repo.(storage.OIDCUserRepository); ok && oidcRepo != nil {
		return r.provisionJITUserViaOIDCRepo(ctx, oidcRepo, p, jitUser)
	}
	if createErr := r.repo.CreateUser(ctx, jitUser); createErr != nil {
		return nil, &domain.GatewayError{
			StatusCode: http.StatusServiceUnavailable,
			Type:       domain.ErrorTypeServer,
			Code:       "user_provisioning_unavailable",
			Message:    "Unable to provision JIT user: " + createErr.Error(),
			Retryable:  true,
		}
	}
	return jitUser, nil
}

func buildResolverJITUser(p userResolutionParams, teamID string) *domain.User {
	email := strings.TrimSpace(p.email)
	if email == "" {
		subject := p.subject
		if p.issuer != "" {
			subject = p.issuer + "\x00" + subject
		}
		email = synthesizeOIDCEmail(p.orgID, subject)
	}
	jitRole := p.resolvedRole
	if jitRole == "" {
		jitRole = resolveJITRole(p.claimRole, p.defaultRole, p.allowPrivilegedRoleClaims)
	}
	return &domain.User{
		OrgID:             p.orgID,
		TeamID:            teamID,
		Email:             email,
		Name:              firstNonEmpty(p.displayName, email, p.subject),
		Role:              jitRole,
		OIDCIssuer:        p.issuer,
		OIDCSubject:       p.subject,
		BudgetResetPeriod: domain.BudgetResetMonthly,
		IsActive:          true,
		SCIMActive:        true,
	}
}

func (r *Resolver) provisionJITUserViaOIDCRepo(
	ctx context.Context,
	oidcRepo storage.OIDCUserRepository,
	p userResolutionParams,
	jitUser *domain.User,
) (*domain.User, error) {
	createdUser, _, jitErr := oidcRepo.GetOrCreateUserByOIDCSubject(ctx, jitUser)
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
			Code:       "user_provisioning_unavailable",
			Message:    "Unable to provision JIT user: " + jitErr.Error(),
			Retryable:  true,
		}
	}
	if p.jwt && (createdUser == nil || createdUser.OrgID != p.orgID || createdUser.OIDCIssuer != p.issuer || createdUser.OIDCSubject != p.subject) {
		return nil, invalidAPIKeyError()
	}
	return createdUser, nil
}

// lookupJWTUser resolves an issuer-bound user first. Subject-only accounts are
// usable only with a single identity provider and an unambiguous repository match.
func lookupJWTUser(ctx context.Context, repo any, verifier *JWTVerifier, orgID, legacyOrgID, issuer, subject string) (*domain.User, error) {
	users, ok := repo.(storage.OIDCUserRepository)
	if !ok || users == nil {
		return nil, storage.ErrNotFound
	}
	if orgID != "" && issuer != "" {
		user, err := users.GetUserByOIDCIdentity(ctx, orgID, issuer, subject)
		if !errors.Is(err, storage.ErrNotFound) {
			return user, err
		}
	}
	if !verifier.SingleIdentityIssuer() {
		return nil, storage.ErrNotFound
	}
	return users.GetUserByOIDCIdentity(ctx, legacyOrgID, "", subject)
}

func (r *Resolver) lookupUserByOrgAndSubject(ctx context.Context, orgID, subject string) (*domain.User, error) {
	if oidcRepo, ok := r.repo.(storage.OIDCUserRepository); ok && oidcRepo != nil {
		return oidcRepo.GetUserByOrgAndOIDCSubject(ctx, orgID, subject)
	}
	u, err := r.repo.GetUserByOIDCSubject(ctx, subject)
	if err != nil {
		return nil, storage.ErrNotFound
	}
	if u == nil || u.OrgID != orgID {
		return nil, storage.ErrNotFound
	}
	return u, nil
}

func (r *Resolver) lookupUserByOrgAndEmail(ctx context.Context, orgID, email string) (*domain.User, error) {
	if oidcRepo, ok := r.repo.(storage.OIDCUserRepository); ok && oidcRepo != nil {
		u, err := oidcRepo.GetUserByOrgAndEmail(ctx, orgID, email)
		if err != nil {
			return nil, err
		}
		if u == nil {
			return nil, storage.ErrNotFound
		}
		return u, nil
	}
	users, err := r.repo.ListUsers(ctx, orgID)
	if err != nil {
		return nil, err
	}
	for _, u := range users {
		if u != nil && strings.EqualFold(u.Email, email) && u.OrgID == orgID {
			return u, nil
		}
	}
	return nil, storage.ErrNotFound
}

func (r *Resolver) validateOrgTeam(ctx context.Context, orgID, teamID string) (*domain.Team, error) {
	team, err := r.repo.GetTeam(ctx, teamID)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) || strings.Contains(strings.ToLower(err.Error()), "not found") {
			return nil, &domain.GatewayError{
				StatusCode: http.StatusForbidden,
				Type:       domain.ErrorTypePermission,
				Code:       "team_not_found",
				Message:    "Team associated with this identity was not found",
			}
		}
		return nil, &domain.GatewayError{
			StatusCode: http.StatusServiceUnavailable,
			Type:       domain.ErrorTypeServer,
			Code:       "team_policy_unavailable",
			Message:    "Unable to resolve team policy",
			Retryable:  true,
		}
	}
	if team.OrgID != orgID {
		return nil, &domain.GatewayError{
			StatusCode: http.StatusForbidden,
			Type:       domain.ErrorTypePermission,
			Code:       "team_org_mismatch",
			Message:    "Team does not belong to the target organization",
		}
	}
	if !team.IsActive {
		return nil, &domain.GatewayError{
			StatusCode: http.StatusForbidden,
			Type:       domain.ErrorTypePermission,
			Code:       "team_inactive",
			Message:    "Team associated with this identity is inactive",
		}
	}
	return team, nil
}

func (r *Resolver) projectUserIdentity(
	ctx context.Context,
	org *domain.Organization,
	user *domain.User,
	principal *domain.Principal,
	teamIDOverride string,
) (*domain.IdentityContext, error) {
	teamID := strings.TrimSpace(teamIDOverride)
	if teamID == "" {
		teamID = strings.TrimSpace(user.TeamID)
	}

	prefixMethod := "oidc"
	if principal != nil && principal.AuthMethod != "" {
		prefixMethod = principal.AuthMethod
	}

	idCtx := &domain.IdentityContext{
		KeyPrefix:                    fmt.Sprintf("%s:%s", prefixMethod, user.ID),
		OrgID:                        org.ID,
		TeamID:                       teamID,
		UserID:                       user.ID,
		Role:                         user.Role,
		SCIMActive:                   user.SCIMActive,
		Principal:                    principal,
		AllowedEndpoints:             []string{"*"},
		UserRPMLimit:                 user.RPMLimit,
		UserTPMLimit:                 user.TPMLimit,
		UserMaxConcurrent:            user.MaxConcurrentRequests,
		UserBatchEnqueuedTokenLimit:  user.BatchEnqueuedTokenLimit,
		UserMaxBudgetMicros:          user.MaxBudgetMicros,
		UserTempBudgetIncreaseMicros: user.TempBudgetIncreaseMicros,
		UserTempBudgetExpiresAt:      user.TempBudgetExpiresAt,
		UserSoftBudgetMicros:         user.SoftBudgetMicros,
		UserThrottleOnBudgetExceeded: user.ThrottleOnBudgetExceeded,
		UserBudgetFallbacks:          domain.CloneBudgetFallbacks(user.BudgetFallbacks),
		UserSpentMicros:              user.SpentMicros,
		OrgRPMLimit:                  org.RPMLimit,
		OrgTPMLimit:                  org.TPMLimit,
		OrgMaxConcurrent:             org.MaxConcurrentRequests,
		OrgBatchEnqueuedTokenLimit:   org.BatchEnqueuedTokenLimit,
		OrgMaxIterations:             org.MaxIterations,
		OrgMaxBudgetPerSessionMicros: org.MaxBudgetPerSessionMicros,
		OrgMaxBudgetMicros:           org.MaxBudgetMicros,
		OrgTempBudgetIncreaseMicros:  org.TempBudgetIncreaseMicros,
		OrgTempBudgetExpiresAt:       org.TempBudgetExpiresAt,
		OrgSoftBudgetMicros:          org.SoftBudgetMicros,
		OrgThrottleOnBudgetExceeded:  org.ThrottleOnBudgetExceeded,
		OrgBudgetFallbacks:           domain.CloneBudgetFallbacks(org.BudgetFallbacks),
		OrgSpentMicros:               org.SpentMicros,
	}

	if teamID != "" {
		team, err := r.validateOrgTeam(ctx, org.ID, teamID)
		if err != nil {
			return nil, err
		}
		idCtx.TeamAllowedModels = slices.Clone(team.AllowedModels)
		idCtx.TeamAllowedDeployments = slices.Clone(team.AllowedDeployments)
		idCtx.TeamAllowedMCPServers = slices.Clone(team.AllowedMCPServers)
		idCtx.TeamAllowedMCPTools = slices.Clone(team.AllowedMCPTools)
		idCtx.TeamAllowedMCPToolsets = slices.Clone(team.AllowedMCPToolsets)
		idCtx.TeamAllowedA2AAgents = slices.Clone(team.AllowedA2AAgents)
		idCtx.TeamAllowedClientApps = slices.Clone(team.AllowedClientApps)
		idCtx.TeamMinPriorityRank = team.MinPriorityRank
		idCtx.TeamAllowedRoutingTags = slices.Clone(team.AllowedRoutingTags)
		idCtx.TeamRPMLimit = team.RPMLimit
		idCtx.TeamTPMLimit = team.TPMLimit
		idCtx.TeamMCPRPMLimit = team.MCPRPMLimit
		idCtx.TeamMaxConcurrent = team.MaxConcurrentRequests
		idCtx.TeamBatchEnqueuedTokenLimit = team.BatchEnqueuedTokenLimit
		idCtx.TeamMaxIterations = team.MaxIterations
		idCtx.TeamMaxBudgetPerSessionMicros = team.MaxBudgetPerSessionMicros
		idCtx.TeamMaxBudgetMicros = team.MaxBudgetMicros
		idCtx.TeamTempBudgetIncreaseMicros = team.TempBudgetIncreaseMicros
		idCtx.TeamTempBudgetExpiresAt = team.TempBudgetExpiresAt
		idCtx.TeamSoftBudgetMicros = team.SoftBudgetMicros
		idCtx.TeamThrottleOnBudgetExceeded = team.ThrottleOnBudgetExceeded
		idCtx.TeamBudgetFallbacks = domain.CloneBudgetFallbacks(team.BudgetFallbacks)
		idCtx.TeamSpentMicros = team.SpentMicros

		if pmRepo, ok := r.repo.(storage.ProjectAndMembershipRepository); ok && pmRepo != nil {
			membership, memErr := pmRepo.GetTeamMembership(ctx, teamID, user.ID)
			if memErr == nil && membership != nil && membership.OrgID == org.ID && membership.TeamID == teamID {
				idCtx.TeamMemberAllowedModels = slices.Clone(membership.AllowedModels)
				idCtx.TeamMemberMaxBudgetMicros = membership.MaxBudgetMicros
				idCtx.TeamMemberSpentMicros = membership.SpentMicros
				idCtx.TeamMemberRPMLimit = membership.RPMLimit
				idCtx.TeamMemberTPMLimit = membership.TPMLimit
				if membership.Role != "" &&
					user.Role != domain.RolePlatformAdmin &&
					user.Role != domain.RoleOrgAdmin &&
					user.Role != domain.RoleOrgViewer {
					idCtx.Role = membership.Role
				}
			} else if memErr != nil && !errors.Is(memErr, storage.ErrNotFound) {
				return nil, &domain.GatewayError{
					StatusCode: http.StatusServiceUnavailable,
					Type:       domain.ErrorTypeServer,
					Code:       errCodeTeamMembershipUnavailable,
					Message:    "Unable to resolve team membership policy",
					Retryable:  true,
				}
			}
		}
	}

	return idCtx, nil
}

func resolveJITRole(claimRole, defaultRole string, allowPrivilegedClaims bool) domain.Role {
	if role, ok := parseValidDomainRole(claimRole); ok {
		if !isPrivilegedDirectRoleClaim(role) || allowPrivilegedClaims {
			return role
		}
	}
	if role, ok := parseValidDomainRole(defaultRole); ok {
		return role
	}
	return domain.RoleDeveloper
}

func parseValidDomainRole(raw string) (domain.Role, bool) {
	r := domain.Role(strings.ToLower(strings.TrimSpace(raw)))
	switch r {
	case domain.RolePlatformAdmin,
		domain.RoleOrgAdmin,
		domain.RoleOrgViewer,
		domain.RoleTeamAdmin,
		domain.RoleDeveloper,
		domain.RoleServiceAccount,
		domain.RoleViewer:
		return r, true
	default:
		return "", false
	}
}

func extractRawDisplayName(raw map[string]any, fallbacks ...string) string {
	if raw != nil {
		if v, ok := raw["name"].(string); ok && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return firstNonEmpty(fallbacks...)
}

func synthesizeOIDCEmail(orgID, subject string) string {
	cleanSub := strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			return r
		}
		return '-'
	}, strings.TrimSpace(subject))
	if cleanSub == "" {
		cleanSub = "oidc-user"
	}
	cleanOrg := strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			return r
		}
		return '-'
	}, strings.TrimSpace(orgID))
	if cleanOrg == "" {
		cleanOrg = "default"
	}
	return fmt.Sprintf("%s@%s.oidc.local", cleanSub, cleanOrg)
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

func invalidAPIKeyError() *domain.GatewayError {
	return &domain.GatewayError{
		StatusCode: http.StatusUnauthorized,
		Type:       domain.ErrorTypeAuthentication,
		Code:       "invalid_api_key",
		Message:    "Invalid or revoked virtual API key",
	}
}
