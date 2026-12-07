package gateway

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/auth"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
)

// KeyRotatedSecretEvent carries a newly minted virtual key secret produced during automated rotation.
type KeyRotatedSecretEvent struct {
	OrgID                 string     `json:"org_id"`
	TeamID                string     `json:"team_id,omitempty"`
	UserID                string     `json:"user_id,omitempty"`
	VirtualKeyID          string     `json:"virtual_key_id"`
	Name                  string     `json:"name"`
	KeyPrefix             string     `json:"key_prefix"`
	PreviousKeyPrefix     string     `json:"previous_key_prefix,omitempty"`
	RawKey                string     `json:"raw_key"`
	DeprecatedKeyRevokeAt *time.Time `json:"deprecated_key_revoke_at,omitempty"`
	NextRotationAt        *time.Time `json:"next_rotation_at,omitempty"`
	RotatedAt             time.Time  `json:"rotated_at"`
}

// KeySecretSink receives newly minted virtual key secrets from scheduled rotation sweeps.
type KeySecretSink interface {
	DeliverRotatedSecret(ctx context.Context, event KeyRotatedSecretEvent) error
}

// KeySecretSinkFunc adapts a Go function into a KeySecretSink.
type KeySecretSinkFunc func(ctx context.Context, event KeyRotatedSecretEvent) error

// DeliverRotatedSecret invokes f(ctx, event).
func (f KeySecretSinkFunc) DeliverRotatedSecret(ctx context.Context, event KeyRotatedSecretEvent) error {
	return f(ctx, event)
}

func wrapKeySecretSink(sink KeySecretSink) auth.KeySecretSink {
	if sink == nil {
		return nil
	}
	return auth.KeySecretSinkFunc(func(ctx context.Context, ev auth.KeyRotatedSecretEvent) error {
		return sink.DeliverRotatedSecret(ctx, KeyRotatedSecretEvent{
			OrgID:                 ev.OrgID,
			TeamID:                ev.TeamID,
			UserID:                ev.UserID,
			VirtualKeyID:          ev.VirtualKeyID,
			Name:                  ev.Name,
			KeyPrefix:             ev.KeyPrefix,
			PreviousKeyPrefix:     ev.PreviousKeyPrefix,
			RawKey:                ev.RawKey,
			DeprecatedKeyRevokeAt: ev.DeprecatedKeyRevokeAt,
			NextRotationAt:        ev.NextRotationAt,
			RotatedAt:             ev.RotatedAt,
		})
	})
}

// Identity carries the authenticated tenant, principal, allowlist, and rate-limit context
// returned by a CustomAuthenticator or inspected by a CustomAuthorizer.
//
// When AuthDecision.RunPostChecks is true, model, deployment, MCP, A2A, client-app, and
// routing-tag allowlist slices use tri-state semantics: nil inherits parent scope, an empty
// non-nil slice ([]string{}) denies all, and a non-empty slice allowlists matching entries.
// AllowedEndpoints defaults to ["*"] when empty (nil or []string{}) to match standard
// embedded identity resolution; supply explicit endpoint patterns (e.g. ["/v1/chat/completions"])
// to restrict endpoints. When AuthDecision.RunPostChecks is false, inline allowlists and
// rate/budget limits on Identity are skipped and AllowedEndpoints defaults to ["*"].
// MaxBudgetMicros is denominated in exact integer micro-dollars ($1.00 = 1,000,000 µ$).
type Identity struct {
	VirtualKeyID          string   `json:"virtual_key_id,omitempty"`
	KeyPrefix             string   `json:"key_prefix,omitempty"`
	OrgID                 string   `json:"org_id"`
	TeamID                string   `json:"team_id,omitempty"`
	ProjectID             string   `json:"project_id,omitempty"`
	UserID                string   `json:"user_id,omitempty"`
	Role                  string   `json:"role,omitempty"`
	KeyType               string   `json:"key_type,omitempty"`
	AllowedModels         []string `json:"allowed_models,omitempty"`
	AllowedDeployments    []string `json:"allowed_deployments,omitempty"`
	AllowedEndpoints      []string `json:"allowed_endpoints,omitempty"`
	AllowedMCPServers     []string `json:"allowed_mcp_servers"`
	AllowedMCPTools       []string `json:"allowed_mcp_tools"`
	AllowedMCPToolsets    []string `json:"allowed_mcp_toolsets"`
	AllowedA2AAgents      []string `json:"allowed_a2a_agents"`
	AllowedClientApps     []string `json:"allowed_client_apps"`
	RPMLimit              int      `json:"rpm_limit,omitempty"`
	TPMLimit              int      `json:"tpm_limit,omitempty"`
	MaxConcurrentRequests int      `json:"max_concurrent_requests,omitempty"`
	MaxBudgetMicros       int64    `json:"max_budget_micros,omitempty"`
	MinPriorityRank       int      `json:"min_priority_rank,omitempty"`
	AllowedRoutingTags    []string `json:"allowed_routing_tags,omitempty"`
}

// AuthError represents an explicit, fail-closed authentication rejection returned by a
// CustomAuthenticator or EvaluateCustomAuth. In CustomAuthModeAuto, returning an *AuthError
// rejects the request immediately instead of falling back to standard gateway authentication.
type AuthError struct {
	StatusCode int    `json:"status_code"`
	Code       string `json:"code"`
	Message    string `json:"message"`
}

// Error formats AuthError for standard Go error handling.
func (e *AuthError) Error() string {
	if e == nil {
		return ""
	}
	if e.Code != "" {
		return fmt.Sprintf("[%d:%s] %s", e.StatusCode, e.Code, e.Message)
	}
	return e.Message
}

// NewAuthError constructs a fail-closed AuthError with an HTTP status code (defaulting to 401),
// machine-readable code, and human-readable message.
func NewAuthError(statusCode int, code, message string) *AuthError {
	if statusCode <= 0 {
		statusCode = http.StatusUnauthorized
	}
	return &AuthError{
		StatusCode: statusCode,
		Code:       strings.TrimSpace(code),
		Message:    strings.TrimSpace(message),
	}
}

func authErrorToGatewayError(err error) *domain.GatewayError {
	if err == nil {
		return nil
	}
	var gwErr *domain.GatewayError
	if errors.As(err, &gwErr) && gwErr != nil {
		return gwErr
	}
	var authErr *AuthError
	if errors.As(err, &authErr) && authErr != nil {
		status := authErr.StatusCode
		if status <= 0 {
			status = http.StatusUnauthorized
		}
		errType := domain.ErrorTypeAuthentication
		switch {
		case status == http.StatusForbidden:
			errType = domain.ErrorTypePermission
		case status == http.StatusBadRequest:
			errType = domain.ErrorTypeInvalidRequest
		case status >= http.StatusInternalServerError:
			errType = domain.ErrorTypeServer
		}
		return &domain.GatewayError{
			StatusCode: status,
			Type:       errType,
			Code:       authErr.Code,
			Message:    authErr.Message,
		}
	}
	return &domain.GatewayError{
		StatusCode: http.StatusUnauthorized,
		Type:       domain.ErrorTypeAuthentication,
		Code:       "custom_auth_failed",
		Message:    err.Error(),
	}
}

func cloneOptionalStringSlice(in []string) []string {
	if in == nil {
		return nil
	}
	return slices.Clone(in)
}

func toDomainIdentity(id *Identity, runPostChecks bool) *domain.IdentityContext {
	if id == nil {
		return nil
	}
	out := &domain.IdentityContext{
		OrgID:        id.OrgID,
		TeamID:       id.TeamID,
		ProjectID:    id.ProjectID,
		UserID:       id.UserID,
		VirtualKeyID: id.VirtualKeyID,
		KeyPrefix:    id.KeyPrefix,
		KeyType:      domain.KeyType(id.KeyType),
		Role:         domain.Role(id.Role),
	}
	if !runPostChecks {
		out.AllowedEndpoints = []string{"*"}
		return out
	}
	out.KeyAllowedModels = cloneOptionalStringSlice(id.AllowedModels)
	out.KeyAllowedDeployments = cloneOptionalStringSlice(id.AllowedDeployments)
	if len(id.AllowedEndpoints) == 0 {
		out.AllowedEndpoints = []string{"*"}
	} else {
		out.AllowedEndpoints = cloneOptionalStringSlice(id.AllowedEndpoints)
	}
	out.KeyAllowedMCPServers = cloneOptionalStringSlice(id.AllowedMCPServers)
	out.KeyAllowedMCPTools = cloneOptionalStringSlice(id.AllowedMCPTools)
	out.KeyAllowedMCPToolsets = cloneOptionalStringSlice(id.AllowedMCPToolsets)
	out.KeyAllowedA2AAgents = cloneOptionalStringSlice(id.AllowedA2AAgents)
	out.KeyAllowedClientApps = cloneOptionalStringSlice(id.AllowedClientApps)
	out.KeyRPMLimit = id.RPMLimit
	out.KeyTPMLimit = id.TPMLimit
	out.KeyMaxConcurrent = id.MaxConcurrentRequests
	out.KeyMaxBudgetMicros = id.MaxBudgetMicros
	out.KeyMinPriorityRank = id.MinPriorityRank
	out.KeyAllowedRoutingTags = cloneOptionalStringSlice(id.AllowedRoutingTags)
	return out
}

func fromDomainIdentity(id *domain.IdentityContext) *Identity {
	if id == nil {
		return nil
	}
	return &Identity{
		VirtualKeyID:          id.VirtualKeyID,
		KeyPrefix:             id.KeyPrefix,
		OrgID:                 id.OrgID,
		TeamID:                id.TeamID,
		ProjectID:             id.ProjectID,
		UserID:                id.UserID,
		Role:                  string(id.Role),
		KeyType:               string(id.KeyType),
		AllowedModels:         cloneOptionalStringSlice(id.KeyAllowedModels),
		AllowedDeployments:    cloneOptionalStringSlice(id.KeyAllowedDeployments),
		AllowedEndpoints:      cloneOptionalStringSlice(id.AllowedEndpoints),
		AllowedMCPServers:     cloneOptionalStringSlice(id.KeyAllowedMCPServers),
		AllowedMCPTools:       cloneOptionalStringSlice(id.KeyAllowedMCPTools),
		AllowedMCPToolsets:    cloneOptionalStringSlice(id.KeyAllowedMCPToolsets),
		AllowedA2AAgents:      cloneOptionalStringSlice(id.KeyAllowedA2AAgents),
		AllowedClientApps:     cloneOptionalStringSlice(id.KeyAllowedClientApps),
		RPMLimit:              id.KeyRPMLimit,
		TPMLimit:              id.KeyTPMLimit,
		MaxConcurrentRequests: id.KeyMaxConcurrent,
		MaxBudgetMicros:       id.KeyMaxBudgetMicros,
		MinPriorityRank:       id.KeyMinPriorityRank,
		AllowedRoutingTags:    cloneOptionalStringSlice(id.KeyAllowedRoutingTags),
	}
}

// CustomAuthMode controls how a CustomAuthenticator participates in inbound request authentication.
type CustomAuthMode string

const (
	// CustomAuthModeOff disables custom authentication and uses standard gateway authentication.
	CustomAuthModeOff CustomAuthMode = "off"
	// CustomAuthModeOn requires the custom authenticator to succeed; abstentions or errors fail closed.
	CustomAuthModeOn CustomAuthMode = "on"
	// CustomAuthModeAuto runs the custom authenticator first and falls back to standard gateway
	// authentication when it returns a nil decision or a non-AuthError error, while failing
	// closed on explicit *AuthError rejections.
	CustomAuthModeAuto CustomAuthMode = "auto"
)

// ParseCustomAuthMode normalizes and validates a CustomAuthMode string.
// An empty string resolves to CustomAuthModeOff.
func ParseCustomAuthMode(raw string) (CustomAuthMode, error) {
	mode := CustomAuthMode(strings.ToLower(strings.TrimSpace(raw)))
	switch mode {
	case "":
		return CustomAuthModeOff, nil
	case CustomAuthModeOff, CustomAuthModeOn, CustomAuthModeAuto:
		return mode, nil
	default:
		return "", fmt.Errorf("unsupported custom auth mode %q (expected \"on\", \"off\", or \"auto\")", raw)
	}
}

// Valid reports whether m is a recognized CustomAuthMode value.
func (m CustomAuthMode) Valid() bool {
	switch CustomAuthMode(strings.ToLower(strings.TrimSpace(string(m)))) {
	case CustomAuthModeOff, CustomAuthModeOn, CustomAuthModeAuto:
		return true
	default:
		return false
	}
}

// WithCustomAuthenticator installs an inbound data-plane authentication hook
// on an embedded gateway. Organization and persisted gateway policies apply
// to custom identities. A returned virtual key always uses stored key policy.
func WithCustomAuthenticator(mode CustomAuthMode, authenticator CustomAuthenticator) Option {
	return func(c *clientConfig) {
		c.customAuthMode = mode
		c.customAuthenticator = authenticator
	}
}

// AuthDecision represents the authentication outcome returned by a CustomAuthenticator.
// Callers must populate either Identity (direct caller Identity) or VirtualKey (gateway virtual key
// to resolve via standard key lookup), never both.
type AuthDecision struct {
	// Identity provides a pre-resolved gateway Identity directly.
	Identity *Identity `json:"identity,omitempty"`
	// VirtualKey supplies a gateway virtual API key (`sk-gw-...`) to resolve via standard auth.
	VirtualKey string `json:"virtual_key,omitempty"`
	// RunPostChecks applies model, endpoint, and quota constraints supplied in a
	// direct Identity. Stored virtual key and tenant policies apply independently.
	RunPostChecks bool `json:"run_post_checks,omitempty"`
}

// CustomAuthenticator evaluates an inbound HTTP request and returns an AuthDecision,
// nil to abstain (falling back to standard auth when running in CustomAuthModeAuto),
// or an error to reject or abort authentication.
type CustomAuthenticator interface {
	Authenticate(ctx context.Context, r *http.Request) (*AuthDecision, error)
}

// CustomAuthenticatorFunc adapts a Go function into a CustomAuthenticator.
type CustomAuthenticatorFunc func(ctx context.Context, r *http.Request) (*AuthDecision, error)

// Authenticate invokes f(ctx, r).
func (f CustomAuthenticatorFunc) Authenticate(ctx context.Context, r *http.Request) (*AuthDecision, error) {
	return f(ctx, r)
}

// EvaluateCustomAuth executes authenticator according to mode ("on", "off", or "auto").
//
// Return semantics:
//   - (*AuthDecision, nil): custom authentication succeeded; the caller honors the returned
//     Identity or VirtualKey (and enforces RBAC/budget checks when RunPostChecks is true).
//   - (nil, nil): fall back to standard gateway authentication (occurs in "off" mode, or in "auto"
//     mode when authenticator is nil, returns (nil, nil), or returns a non-*AuthError error).
//   - (nil, *AuthError): authentication failed closed and must be rejected.
func EvaluateCustomAuth(ctx context.Context, r *http.Request, mode CustomAuthMode, authenticator CustomAuthenticator) (*AuthDecision, error) {
	normalizedMode, err := ParseCustomAuthMode(string(mode))
	if err != nil {
		return nil, NewAuthError(http.StatusInternalServerError, "invalid_custom_auth_mode", err.Error())
	}

	if normalizedMode == CustomAuthModeOff {
		return nil, nil
	}

	if r == nil {
		return nil, NewAuthError(http.StatusBadRequest, "invalid_request", "HTTP request is required for custom authentication")
	}

	if authenticator == nil {
		if normalizedMode == CustomAuthModeAuto {
			return nil, nil
		}
		return nil, NewAuthError(http.StatusUnauthorized, "custom_auth_unavailable", "Custom authentication is enabled but no authenticator is configured")
	}

	if ctx == nil {
		ctx = r.Context()
	}
	if ctx == nil {
		ctx = context.Background()
	}

	decision, err := authenticator.Authenticate(ctx, r)
	if err != nil {
		var authErr *AuthError
		if errors.As(err, &authErr) && authErr != nil {
			return nil, authErr
		}
		var gwErr *domain.GatewayError
		if errors.As(err, &gwErr) && gwErr != nil {
			return nil, NewAuthError(gwErr.StatusCode, gwErr.Code, gwErr.Message)
		}
		if normalizedMode == CustomAuthModeAuto {
			return nil, nil
		}
		return nil, NewAuthError(http.StatusUnauthorized, "custom_auth_failed", err.Error())
	}

	if decision == nil {
		if normalizedMode == CustomAuthModeAuto {
			return nil, nil
		}
		return nil, NewAuthError(http.StatusUnauthorized, "custom_auth_rejected", "Custom authenticator did not return an authentication decision")
	}

	trimmedKey := strings.TrimSpace(decision.VirtualKey)
	hasIdentity := decision.Identity != nil
	hasKey := trimmedKey != ""

	if !hasIdentity && !hasKey {
		return nil, NewAuthError(http.StatusUnauthorized, "invalid_custom_auth_decision", "Custom authenticator decision must specify either Identity or VirtualKey")
	}
	if hasIdentity && hasKey {
		return nil, NewAuthError(http.StatusUnauthorized, "ambiguous_custom_auth_decision", "Custom authenticator decision must not specify both Identity and VirtualKey")
	}

	return &AuthDecision{
		Identity:      decision.Identity,
		VirtualKey:    trimmedKey,
		RunPostChecks: decision.RunPostChecks,
	}, nil
}
