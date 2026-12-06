package scim

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/goroute-ai/ai-gateway-go/internal/auth"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

// SCIM 2.0 protocol media type, schema URNs, patch verbs, and error types.
const (
	ContentType        = "application/scim+json"
	SchemaUser         = "urn:ietf:params:scim:schemas:core:2.0:User"
	SchemaGroup        = "urn:ietf:params:scim:schemas:core:2.0:Group"
	SchemaListResponse = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
	SchemaPatchOp      = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
	SchemaError        = "urn:ietf:params:scim:api:messages:2.0:Error"
	PatchOpAdd         = "add"
	PatchOpRemove      = "remove"
	PatchOpReplace     = "replace"

	ErrorTypeInvalidSyntax = "invalidSyntax"
	ErrorTypeInvalidValue  = "invalidValue"
	ErrorTypeInvalidFilter = "invalidFilter"
	ErrorTypeInvalidPath   = "invalidPath"
	ErrorTypeUniqueness    = "uniqueness"

	attrName = "name"
)

// Error represents a structured RFC 7644 SCIM error response. When Internal is
// non-nil, HTTP adapters should log Internal safely and return Detail publicly.
type Error struct {
	StatusCode int
	SCIMType   string
	Detail     string
	Internal   error
}

// Error implements the error interface.
func (e *Error) Error() string {
	if e == nil {
		return ""
	}
	return e.Detail
}

// Meta carries standard RFC 7643 resource metadata.
type Meta struct {
	ResourceType string `json:"resourceType"`
	Created      string `json:"created,omitempty"`
	LastModified string `json:"lastModified,omitempty"`
	Location     string `json:"location,omitempty"`
}

// Name represents an RFC 7643 SCIM User name object.
type Name struct {
	Formatted  string `json:"formatted,omitempty"`
	GivenName  string `json:"givenName,omitempty"`
	FamilyName string `json:"familyName,omitempty"`
}

// Email represents an RFC 7643 SCIM email attribute entry.
type Email struct {
	Value   string `json:"value"`
	Type    string `json:"type,omitempty"`
	Primary bool   `json:"primary,omitempty"`
}

// GroupRef links a SCIM User to one of its Groups.
type GroupRef struct {
	Value   string `json:"value"`
	Display string `json:"display,omitempty"`
	Ref     string `json:"$ref,omitempty"`
}

// RoleRef represents a SCIM User role assignment entry.
type RoleRef struct {
	Value   string `json:"value"`
	Primary bool   `json:"primary,omitempty"`
}

// UserResource is the SCIM 2.0 wire representation of a gateway user.
type UserResource struct {
	Schemas     []string   `json:"schemas"`
	ID          string     `json:"id"`
	ExternalID  string     `json:"externalId,omitempty"`
	UserName    string     `json:"userName"`
	Name        *Name      `json:"name,omitempty"`
	DisplayName string     `json:"displayName,omitempty"`
	Emails      []Email    `json:"emails,omitempty"`
	Active      bool       `json:"active"`
	Groups      []GroupRef `json:"groups,omitempty"`
	Roles       []RoleRef  `json:"roles,omitempty"`
	Meta        Meta       `json:"meta"`
}

// UserRequest is the SCIM 2.0 request payload for POST/PUT /scim/v2/Users.
type UserRequest struct {
	Schemas     []string  `json:"schemas"`
	ExternalID  string    `json:"externalId"`
	UserName    string    `json:"userName"`
	Name        *Name     `json:"name"`
	DisplayName string    `json:"displayName"`
	Emails      []Email   `json:"emails"`
	Active      *bool     `json:"active"`
	Roles       []RoleRef `json:"roles"`
}

// MemberRef links a SCIM Group to one of its member Users.
type MemberRef struct {
	Value   string `json:"value"`
	Display string `json:"display,omitempty"`
	Ref     string `json:"$ref,omitempty"`
}

// GroupResource is the SCIM 2.0 wire representation of a gateway team.
type GroupResource struct {
	Schemas     []string    `json:"schemas"`
	ID          string      `json:"id"`
	DisplayName string      `json:"displayName"`
	Members     []MemberRef `json:"members"`
	Meta        Meta        `json:"meta"`
}

// GroupRequest is the SCIM 2.0 request payload for POST/PUT /scim/v2/Groups.
type GroupRequest struct {
	Schemas     []string    `json:"schemas"`
	DisplayName string      `json:"displayName"`
	Members     []MemberRef `json:"members"`
}

// PatchRequest is the RFC 7644 PatchOp envelope for Users and Groups.
type PatchRequest struct {
	Schemas    []string        `json:"schemas"`
	Operations []PatchOpDetail `json:"Operations"`
}

// PatchOpDetail describes a single SCIM PATCH operation.
type PatchOpDetail struct {
	Op    string          `json:"op"`
	Path  string          `json:"path,omitempty"`
	Value json.RawMessage `json:"value,omitempty"`
}

// ListResponse is the RFC 7644 ListResponse envelope.
type ListResponse struct {
	Schemas      []string `json:"schemas"`
	TotalResults int      `json:"totalResults"`
	StartIndex   int      `json:"startIndex"`
	ItemsPerPage int      `json:"itemsPerPage"`
	Resources    any      `json:"Resources"`
}

type scopeContextKey int

const orgScopeContextKey scopeContextKey = 1

// Scope carries the authenticated tenant organization and optional caller user ID.
type Scope struct {
	OrgID        string
	CallerUserID string
}

// WithScope attaches scope to ctx.
func WithScope(ctx context.Context, scope Scope) context.Context {
	return context.WithValue(ctx, orgScopeContextKey, scope)
}

// ScopeFromContext extracts the SCIM Scope bound to ctx.
func ScopeFromContext(ctx context.Context) Scope {
	if s, ok := ctx.Value(orgScopeContextKey).(Scope); ok {
		return s
	}
	return Scope{}
}

// OrgFromContext returns the tenant organization ID from ctx.
func OrgFromContext(ctx context.Context) string {
	return ScopeFromContext(ctx).OrgID
}

// IsSelfTarget reports whether target is the authenticated SCIM caller.
func IsSelfTarget(ctx context.Context, target *domain.User) bool {
	if target == nil {
		return false
	}
	scope := ScopeFromContext(ctx)
	if scope.CallerUserID != "" && scope.CallerUserID == target.ID {
		return true
	}
	op := auth.OperatorFromContext(ctx)
	if op == nil || op.AuthMethod == "master_key" || strings.TrimSpace(op.ActorID) == "" {
		return false
	}
	actor := strings.TrimSpace(op.ActorID)
	return actor == target.ID || (target.Email != "" && strings.EqualFold(actor, target.Email))
}

// Service implements SCIM 2.0 authentication, user provisioning, and group management.
type Service struct {
	store Store
	deps  Dependencies
}

// NewService constructs a SCIM Service backed by store and deps.
func NewService(store Store, deps Dependencies) *Service {
	return &Service{
		store: store,
		deps:  deps,
	}
}

// Store returns the backing narrow Store for this service.
func (s *Service) Store() Store {
	if s == nil {
		return nil
	}
	return s.store
}

func (s *Service) capabilities() storage.Capabilities {
	if s == nil || s.deps.Capabilities == nil {
		return storage.Capabilities{}
	}
	return s.deps.Capabilities()
}

func (s *Service) config() Config {
	if s == nil || s.deps.ConfigFunc == nil {
		return Config{StrictSCIMRoles: true}
	}
	return s.deps.ConfigFunc()
}

func (s *Service) auditWithDiff(ctx context.Context, orgID, action, resourceType, resourceID string, meta map[string]any, before, after any) {
	if s != nil && s.deps.AuditWithDiff != nil {
		s.deps.AuditWithDiff(ctx, orgID, action, resourceType, resourceID, meta, before, after)
	}
}

// Authenticate validates SCIM credentials (master admin key, SCIM/admin virtual
// key, or operator JWT/OIDC) and resolves the authorized tenant Scope.
func (s *Service) Authenticate(ctx context.Context, r *http.Request) (*domain.OperatorContext, Scope, *Error) {
	var opts auth.ExtractorOptions
	if s.deps.AuthSvc != nil {
		opts = s.deps.AuthSvc.ExtractorOptions()
	}
	cred, err := auth.ExtractCredentials(r, opts)
	if err != nil {
		return nil, Scope{}, &Error{StatusCode: http.StatusBadRequest, SCIMType: ErrorTypeInvalidSyntax, Detail: err.Error()}
	}
	token := strings.TrimSpace(cred.Token)
	if token == "" {
		return nil, Scope{}, &Error{
			StatusCode: http.StatusUnauthorized,
			Detail:     "Valid SCIM virtual key or org_admin/platform_admin credential is required",
		}
	}

	requestedOrg := strings.TrimSpace(r.URL.Query().Get("org_id"))
	if requestedOrg == "" {
		requestedOrg = strings.TrimSpace(r.Header.Get("X-Gateway-Org-Id"))
	}

	if s.deps.AuthSvc != nil && s.deps.AuthSvc.ValidateAdminKey(token) {
		return s.authenticateMasterKey(ctx, requestedOrg)
	}
	if strings.HasPrefix(token, "sk-gw-") {
		return s.authenticateVirtualKey(ctx, r, token, requestedOrg)
	}
	return s.authenticateOperatorJWT(ctx, cred, requestedOrg)
}

func (s *Service) authenticateMasterKey(ctx context.Context, requestedOrg string) (*domain.OperatorContext, Scope, *Error) {
	orgID := requestedOrg
	if orgID == "" {
		orgID = strings.TrimSpace(s.config().DefaultOrgID)
	}
	if orgID == "" {
		orgID = "org_default"
	}
	org, err := s.requireActiveOrg(ctx, orgID)
	if err != nil {
		return nil, Scope{}, err
	}
	op := &domain.OperatorContext{
		ActorID:        "master_admin",
		Role:           domain.OperatorRolePlatformAdmin,
		OrgID:          org.ID,
		AuthMethod:     "master_key",
		CanImpersonate: true,
	}
	return op, Scope{OrgID: org.ID}, nil
}

func (s *Service) authenticateVirtualKey(ctx context.Context, r *http.Request, token, requestedOrg string) (*domain.OperatorContext, Scope, *Error) {
	idCtx, authErr := s.deps.AuthSvc.AuthenticateVirtualKey(ctx, token)
	if authErr != nil {
		if gwErr, ok := errors.AsType[*domain.GatewayError](authErr); ok {
			return nil, Scope{}, &Error{StatusCode: gwErr.StatusCode, Detail: gwErr.Message}
		}
		return nil, Scope{}, &Error{StatusCode: http.StatusUnauthorized, Detail: authErr.Error()}
	}
	if err := s.authorizeVirtualKeyForSCIM(idCtx, r); err != nil {
		return nil, Scope{}, err
	}
	opRole, err := mapVirtualKeySCIMRole(idCtx.Role)
	if err != nil {
		return nil, Scope{}, err
	}
	targetOrg, err := s.resolveCrossOrgTarget(ctx, idCtx.OrgID, requestedOrg, idCtx.Role == domain.RolePlatformAdmin)
	if err != nil {
		return nil, Scope{}, err
	}
	if targetOrg == "" {
		return nil, Scope{}, &Error{StatusCode: http.StatusForbidden, Detail: "Organization scope is required for SCIM operations"}
	}
	actorID := idCtx.VirtualKeyID
	if idCtx.UserID != "" {
		actorID = idCtx.UserID
	}
	op := &domain.OperatorContext{
		ActorID:    actorID,
		Role:       opRole,
		OrgID:      targetOrg,
		TeamID:     idCtx.TeamID,
		AuthMethod: "virtual_key",
	}
	return op, Scope{OrgID: targetOrg, CallerUserID: strings.TrimSpace(idCtx.UserID)}, nil
}

func (s *Service) authorizeVirtualKeyForSCIM(idCtx *domain.IdentityContext, r *http.Request) *Error {
	if idCtx.KeyType == domain.KeyTypeLLMAPI {
		return &Error{StatusCode: http.StatusForbidden, Detail: `Virtual keys with key_type "llm_api" are not authorized for SCIM endpoints`}
	}
	if idCtx.KeyType == domain.KeyTypeReadOnly && r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions {
		return &Error{StatusCode: http.StatusForbidden, Detail: "Read-only virtual keys cannot mutate SCIM resources"}
	}
	strictSCIMRoles := s.config().StrictSCIMRoles
	isPrivilegedAdmin := idCtx.Role == domain.RoleOrgAdmin || idCtx.Role == domain.RolePlatformAdmin
	hasExplicitSCIMScope := hasSCIMEndpointPattern(idCtx.AllowedEndpoints) && idCtx.TeamID == ""
	endpointAllowed := s.deps.RBAC == nil || s.deps.RBAC.AuthorizeEndpoint(idCtx, r.URL.Path) == nil
	// Only un-narrowed management keys (retaining full /admin/v1/* or * scope) inherit SCIM access.
	managementAdmin := isPrivilegedAdmin && idCtx.KeyType == domain.KeyTypeManagement &&
		auth.MatchAllowedEndpoints(idCtx.AllowedEndpoints, "/admin/v1/*")

	var allowed bool
	if isPrivilegedAdmin {
		allowed = endpointAllowed || managementAdmin
	} else if !strictSCIMRoles && idCtx.Role == domain.RoleServiceAccount {
		allowed = hasExplicitSCIMScope && endpointAllowed
	}
	if !allowed {
		return &Error{StatusCode: http.StatusForbidden, Detail: "Virtual key is not authorized to access SCIM v2 endpoints"}
	}
	return nil
}

func mapVirtualKeySCIMRole(role domain.Role) (domain.OperatorRole, *Error) {
	switch role {
	case domain.RolePlatformAdmin:
		return domain.OperatorRolePlatformAdmin, nil
	case domain.RoleOrgAdmin:
		return domain.OperatorRoleOrgAdmin, nil
	case domain.RoleServiceAccount:
		return domain.OperatorRole(domain.RoleServiceAccount), nil
	default:
		return "", &Error{StatusCode: http.StatusForbidden, Detail: "Virtual key role is not authorized to access SCIM v2 endpoints"}
	}
}

func (s *Service) authenticateOperatorJWT(ctx context.Context, cred auth.ExtractedCredentials, requestedOrg string) (*domain.OperatorContext, Scope, *Error) {
	op, opErr := s.deps.AuthSvc.AuthenticateOperatorWithSource(ctx, cred)
	if opErr != nil {
		if gwErr, ok := errors.AsType[*domain.GatewayError](opErr); ok {
			return nil, Scope{}, &Error{StatusCode: gwErr.StatusCode, Detail: gwErr.Message}
		}
		return nil, Scope{}, &Error{StatusCode: http.StatusUnauthorized, Detail: opErr.Error()}
	}
	if op.Role != domain.OperatorRoleOrgAdmin && op.Role != domain.OperatorRolePlatformAdmin {
		return nil, Scope{}, &Error{StatusCode: http.StatusForbidden, Detail: "SCIM provisioning requires org_admin or platform_admin role"}
	}
	targetOrg, err := s.resolveCrossOrgTarget(ctx, op.OrgID, requestedOrg, op.Role == domain.OperatorRolePlatformAdmin)
	if err != nil {
		return nil, Scope{}, err
	}
	if targetOrg == "" {
		targetOrg = strings.TrimSpace(s.config().DefaultOrgID)
	}
	if targetOrg == "" {
		return nil, Scope{}, &Error{StatusCode: http.StatusBadRequest, SCIMType: ErrorTypeInvalidValue, Detail: "org_id is required"}
	}
	return op, Scope{OrgID: targetOrg}, nil
}

func (s *Service) resolveCrossOrgTarget(ctx context.Context, ownOrg, requestedOrg string, isPlatformAdmin bool) (string, *Error) {
	if requestedOrg == "" || requestedOrg == ownOrg {
		return ownOrg, nil
	}
	if !isPlatformAdmin {
		return "", &Error{StatusCode: http.StatusForbidden, Detail: "Cross-organization SCIM access denied"}
	}
	org, err := s.requireActiveOrg(ctx, requestedOrg)
	if err != nil {
		return "", err
	}
	return org.ID, nil
}

func (s *Service) requireActiveOrg(ctx context.Context, orgID string) (*domain.Organization, *Error) {
	org, err := s.store.GetOrganization(ctx, orgID)
	if err != nil || org == nil || !org.IsActive {
		return nil, &Error{StatusCode: http.StatusForbidden, Detail: "Target organization is inactive or does not exist"}
	}
	return org, nil
}

func hasSCIMEndpointPattern(patterns []string) bool {
	for _, p := range patterns {
		if strings.HasPrefix(strings.TrimSpace(p), "/scim") {
			return true
		}
	}
	return false
}

func (s *Service) lookupUserByID(ctx context.Context, userID string) (*domain.User, error) {
	if s == nil || s.store == nil {
		return nil, storage.ErrNotFound
	}
	if ul := s.capabilities().UserLookup; ul != nil {
		return ul.GetUser(ctx, userID)
	}
	users, err := s.store.ListUsers(ctx, "")
	if err != nil {
		return nil, err
	}
	for _, u := range users {
		if u != nil && u.ID == userID {
			return u, nil
		}
	}
	return nil, storage.ErrNotFound
}

func (s *Service) lookupSCIMUser(ctx context.Context, orgID, userID string) (*domain.User, error) {
	if userID == "" {
		return nil, storage.ErrNotFound
	}
	u, err := s.lookupUserByID(ctx, userID)
	if err == nil && u != nil && u.OrgID == orgID {
		return u, nil
	}
	if scimRepo := s.capabilities().SCIM; scimRepo != nil {
		if u2, extErr := scimRepo.GetUserBySCIMExternalID(ctx, orgID, userID); extErr == nil && u2 != nil && u2.OrgID == orgID {
			return u2, nil
		}
	}
	return nil, storage.ErrNotFound
}
