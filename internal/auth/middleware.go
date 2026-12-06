package auth

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/httpx"
	"github.com/goroute-ai/ai-gateway-go/internal/logger"
)

const (
	// HeaderKeyDeprecated is emitted when a request authenticates with a deprecated virtual key during its rotation grace period.
	HeaderKeyDeprecated = "X-Gateway-Key-Deprecated"
	// HeaderKeyRevokeAt communicates the RFC3339 UTC timestamp when a deprecated virtual key will stop working.
	HeaderKeyRevokeAt = "X-Gateway-Key-Revoke-At"
	// HeaderClientApp identifies the calling client application for allowed_client_apps RBAC enforcement.
	HeaderClientApp = "X-Gateway-Client-App"
	// HeaderClientAppFallback is accepted as a compatibility fallback when X-Gateway-Client-App is absent.
	HeaderClientAppFallback = "X-Client-App"
)

func extractClientAppHeader(r *http.Request) string {
	if r == nil {
		return ""
	}
	if v := strings.TrimSpace(r.Header.Get(HeaderClientApp)); v != "" {
		return v
	}
	return strings.TrimSpace(r.Header.Get(HeaderClientAppFallback))
}

func isMasterAdminIdentity(idCtx *domain.IdentityContext) bool {
	return idCtx != nil && idCtx.VirtualKeyID == "vk_master_admin"
}

// hasExplicitRestrictedClientAppAllowlist reports whether the effective 3-state
// client-app policy is an explicit non-empty list that does not contain "*".
// In that case, omitting the client-app header must not bypass the restriction.
func hasExplicitRestrictedClientAppAllowlist(idCtx *domain.IdentityContext) bool {
	if idCtx == nil || isMasterAdminIdentity(idCtx) {
		return false
	}
	effective := idCtx.KeyAllowedClientApps
	if effective == nil {
		effective = idCtx.TeamAllowedClientApps
	}
	if len(effective) == 0 {
		return false
	}
	for _, app := range effective {
		if strings.TrimSpace(app) == "*" {
			return false
		}
	}
	return true
}

func enforceClientAppPolicy(r *http.Request, idCtx *domain.IdentityContext, rbac *RBACEngine, requireHeader bool) error {
	if rbac == nil || idCtx == nil || isMasterAdminIdentity(idCtx) {
		return nil
	}
	clientApp := extractClientAppHeader(r)
	if clientApp == "" {
		if requireHeader || hasExplicitRestrictedClientAppAllowlist(idCtx) {
			return &domain.GatewayError{
				StatusCode: http.StatusForbidden,
				Type:       domain.ErrorTypePermission,
				Code:       "client_app_required",
				Message:    "Header X-Gateway-Client-App is required by client application access policy",
			}
		}
		return nil
	}
	return rbac.AuthorizeClientApp(idCtx, clientApp)
}

func writeDeprecatedKeyHeaders(w http.ResponseWriter, revokeAt *time.Time) {
	if w == nil || revokeAt == nil {
		return
	}
	w.Header().Set(HeaderKeyDeprecated, "true")
	w.Header().Set(HeaderKeyRevokeAt, revokeAt.UTC().Format(time.RFC3339))
}

func enforceReadOnlyKeyMethod(idCtx *domain.IdentityContext, method string) error {
	if idCtx == nil || idCtx.KeyType != domain.KeyTypeReadOnly {
		return nil
	}
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return nil
	default:
		return &domain.GatewayError{
			StatusCode: http.StatusForbidden,
			Type:       domain.ErrorTypePermission,
			Code:       "read_only_key",
			Message:    "Virtual keys with key_type \"read_only\" only permit read-only HTTP methods",
		}
	}
}

type ctxKey int

const (
	identityContextKey        ctxKey = 1
	operatorContextKey        ctxKey = 2
	selfServiceUserContextKey ctxKey = 3
)

// WithIdentity attaches IdentityContext to a context.Context and propagates
// tenant identity metadata to the structured logger context carrier.
func WithIdentity(ctx context.Context, id *domain.IdentityContext) context.Context {
	if id != nil {
		ctx = logger.WithRequestIdentity(ctx, logger.RequestIdentity{
			OrgID:        id.OrgID,
			TeamID:       id.TeamID,
			VirtualKeyID: id.VirtualKeyID,
			KeyPrefix:    id.KeyPrefix,
			UserID:       id.UserID,
		})
	}
	return context.WithValue(ctx, identityContextKey, id)
}

// IdentityFromContext retrieves the authenticated IdentityContext from context.Context.
func IdentityFromContext(ctx context.Context) *domain.IdentityContext {
	if v, ok := ctx.Value(identityContextKey).(*domain.IdentityContext); ok {
		return v
	}
	return nil
}

// WithOperator attaches OperatorContext to a context.Context and propagates
// operator identity metadata to the structured logger context carrier.
func WithOperator(ctx context.Context, op *domain.OperatorContext) context.Context {
	if op != nil {
		ctx = logger.WithRequestIdentity(ctx, logger.RequestIdentity{
			OrgID:  op.OrgID,
			TeamID: op.TeamID,
			UserID: op.ActorID,
		})
	}
	return context.WithValue(ctx, operatorContextKey, op)
}

// OperatorFromContext retrieves the authenticated OperatorContext from context.Context.
func OperatorFromContext(ctx context.Context) *domain.OperatorContext {
	if v, ok := ctx.Value(operatorContextKey).(*domain.OperatorContext); ok {
		return v
	}
	return nil
}

// WithSelfServiceUser attaches the authenticated self-service domain.User to context.Context.
func WithSelfServiceUser(ctx context.Context, u *domain.User) context.Context {
	return context.WithValue(ctx, selfServiceUserContextKey, u)
}

// SelfServiceUserFromContext retrieves the authenticated self-service domain.User from context.Context.
func SelfServiceUserFromContext(ctx context.Context) *domain.User {
	if v, ok := ctx.Value(selfServiceUserContextKey).(*domain.User); ok {
		return v
	}
	return nil
}

// ExtractBearerToken extracts a token from supported inbound credential headers or route-scoped parameters.
// If conflicting primary credentials are provided, it returns an empty string for backwards compatibility.
func ExtractBearerToken(r *http.Request) string {
	token, _ := ExtractGatewayCredentials(r)
	return token
}

// ExtractGatewayCredentials extracts the caller token from supported inbound credential headers or route-scoped parameters.
// If conflicting primary headers are provided with different values without an explicit gateway override header,
// it returns an ambiguous_gateway_credentials error (HTTP 400).
func ExtractGatewayCredentials(r *http.Request) (string, error) {
	cred, err := ExtractGatewayCredentialsWithSource(r)
	return cred.Token, err
}

// ExtractGatewayCredentialsWithSource extracts the caller credential together with its transport source.
func ExtractGatewayCredentialsWithSource(r *http.Request) (ExtractedCredentials, error) {
	return ExtractCredentials(r, ExtractorOptions{})
}

// AuthenticateDataPlaneRequest executes the canonical Data Plane authentication and
// request-level policy pipeline (DataPlaneResolver or virtual key extraction, optional
// endpoint allowlist check, dynamic access-rule enrichment, read-only method restriction,
// delegated caller narrowing, and client-app policy enforcement).
func AuthenticateDataPlaneRequest(ctx context.Context, svc *Service, rbac *RBACEngine, r *http.Request, checkEndpoint bool) (*domain.IdentityContext, error) {
	var (
		idCtx *domain.IdentityContext
		err   error
	)
	if svc != nil && svc.DataPlaneResolver() != nil {
		idCtx, err = svc.DataPlaneResolver().ResolveRequest(ctx, r)
	} else {
		var opts ExtractorOptions
		if svc != nil {
			opts = svc.ExtractorOptions()
		}
		var cred ExtractedCredentials
		cred, err = ExtractCredentials(r, opts)
		if err == nil {
			if svc == nil {
				return nil, &domain.GatewayError{
					StatusCode: http.StatusInternalServerError,
					Type:       domain.ErrorTypeServer,
					Code:       "auth_not_configured",
					Message:    "Authentication service is not configured",
				}
			}
			idCtx, err = svc.AuthenticateVirtualKey(ctx, cred.Token)
		}
	}
	if err != nil {
		return nil, err
	}
	if rbac != nil {
		if checkEndpoint {
			if err := rbac.AuthorizeEndpoint(idCtx, r.URL.Path); err != nil {
				return nil, err
			}
		}
		if svc == nil || svc.DataPlaneResolver() == nil || svc.DataPlaneResolver().rbac == nil {
			idCtx = rbac.EnrichIdentityWithAccessRules(ctx, idCtx)
		}
	}
	if err := enforceReadOnlyKeyMethod(idCtx, r.Method); err != nil {
		return nil, err
	}
	if svc != nil {
		idCtx, err = ApplyDelegatedCallerNarrowing(ctx, svc.Repo(), idCtx, r)
		if err != nil {
			return nil, err
		}
	}
	requireClientApp := svc != nil && svc.RequireClientAppHeader()
	if err := enforceClientAppPolicy(r, idCtx, rbac, requireClientApp); err != nil {
		return nil, err
	}
	return idCtx, nil
}

// DataPlaneMiddleware authenticates Data Plane requests (`/v1/*`, `/mcp/*`, `/a2a/*`) using
// the Service's configured AuthResolver when present, or Virtual API Keys (`sk-gw-...`) otherwise,
// and enforces endpoint RBAC.
func DataPlaneMiddleware(svc *Service, rbac *RBACEngine) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			idCtx, err := AuthenticateDataPlaneRequest(r.Context(), svc, rbac, r, true)
			if err != nil {
				httpx.WriteHTTPError(w, err)
				return
			}
			if idCtx != nil {
				writeDeprecatedKeyHeaders(w, idCtx.DeprecatedKeyRevokeAt)
			}
			next.ServeHTTP(w, r.WithContext(WithIdentity(r.Context(), idCtx)))
		})
	}
}

// DataPlaneMiddlewareWithResolver authenticates Data Plane requests via an explicit AuthResolver
// and enforces endpoint RBAC.
func DataPlaneMiddlewareWithResolver(resolver *AuthResolver, rbac *RBACEngine) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			idCtx, err := resolver.ResolveRequest(r.Context(), r)
			if err != nil {
				httpx.WriteHTTPError(w, err)
				return
			}
			if idCtx != nil {
				writeDeprecatedKeyHeaders(w, idCtx.DeprecatedKeyRevokeAt)
			}
			if rbac != nil {
				if err := rbac.AuthorizeEndpoint(idCtx, r.URL.Path); err != nil {
					httpx.WriteHTTPError(w, err)
					return
				}
				if resolver == nil || resolver.rbac == nil {
					idCtx = rbac.EnrichIdentityWithAccessRules(r.Context(), idCtx)
				}
			}
			if err := enforceReadOnlyKeyMethod(idCtx, r.Method); err != nil {
				httpx.WriteHTTPError(w, err)
				return
			}
			if resolver != nil {
				idCtx, err = ApplyDelegatedCallerNarrowing(r.Context(), resolver.repo, idCtx, r)
				if err != nil {
					httpx.WriteHTTPError(w, err)
					return
				}
			}
			requireClientApp := resolver != nil && resolver.authSvc != nil && resolver.authSvc.RequireClientAppHeader()
			if err := enforceClientAppPolicy(r, idCtx, rbac, requireClientApp); err != nil {
				httpx.WriteHTTPError(w, err)
				return
			}
			next.ServeHTTP(w, r.WithContext(WithIdentity(r.Context(), idCtx)))
		})
	}
}

// AdminControlPlaneMiddleware protects `/admin/v1/*` routes and resolves OperatorContext from
// MasterAdminKey, admin-role VirtualKey, validated inbound Bearer JWT/OIDC, or Control Plane session cookie/JWT.
// Mutating requests authenticated via session cookie must present a valid X-CSRF-Token header.
func AdminControlPlaneMiddleware(svc *Service) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var opts ExtractorOptions
			if svc != nil {
				opts = svc.ExtractorOptions()
			}
			cred, err := ExtractAdminCredentials(r, opts)
			if err != nil {
				httpx.WriteHTTPError(w, err)
				return
			}
			op, err := svc.AuthenticateOperatorWithSource(r.Context(), cred)
			if err != nil {
				httpx.WriteHTTPError(w, err)
				return
			}
			if cred.Source == CredentialSourceCookie && IsMutatingHTTPMethod(r.Method) {
				if err := ValidateCSRF(r, op); err != nil {
					httpx.WriteHTTPError(w, err)
					return
				}
			}
			if epErr := AuthorizeOperatorEndpoint(op, r.Method, r.URL.Path); epErr != nil {
				httpx.WriteHTTPError(w, epErr)
				return
			}
			if op != nil {
				writeDeprecatedKeyHeaders(w, op.DeprecatedKeyRevokeAt)
			}
			if svc != nil {
				op, err = svc.ResolveImpersonatedOperator(r.Context(), op, r)
				if err != nil {
					httpx.WriteHTTPError(w, err)
					return
				}
			}
			next.ServeHTTP(w, r.WithContext(WithOperator(r.Context(), op)))
		})
	}
}

// SelfServiceMiddleware protects `/v1/self/*` governed developer endpoints and enforces
// session CSRF checks without allowing master-key bypass or cross-user impersonation.
func SelfServiceMiddleware(svc *Service) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var opts ExtractorOptions
			if svc != nil {
				opts = svc.ExtractorOptions()
			}
			cred, err := ExtractAdminCredentials(r, opts)
			if err != nil {
				httpx.WriteHTTPError(w, err)
				return
			}
			user, op, err := svc.AuthenticateSelfServiceUser(r.Context(), cred)
			if err != nil {
				httpx.WriteHTTPError(w, err)
				return
			}
			if cred.Source == CredentialSourceCookie && IsMutatingHTTPMethod(r.Method) {
				if err := ValidateCSRF(r, op); err != nil {
					httpx.WriteHTTPError(w, err)
					return
				}
			}
			if epErr := AuthorizeOperatorEndpoint(op, r.Method, r.URL.Path); epErr != nil {
				httpx.WriteHTTPError(w, epErr)
				return
			}
			if op != nil {
				writeDeprecatedKeyHeaders(w, op.DeprecatedKeyRevokeAt)
			}
			ctx := WithOperator(r.Context(), op)
			ctx = WithSelfServiceUser(ctx, user)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}
