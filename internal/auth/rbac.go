package auth

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	stdpath "path"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
	"github.com/redis/go-redis/v9"
	"golang.org/x/sync/singleflight"
)

type cachedAccessRules struct {
	rules     []*domain.AccessGroupRule
	expiresAt time.Time
}

// RBACEngine enforces Endpoint permissions, Virtual Key model scopes, Team model scopes,
// Dynamic Access Group Rules, Organization Model Policies (Layer 3), and Organization Provider Subscriptions (Layer 2).
type RBACEngine struct {
	repo               RBACStore
	redis              *storage.RedisFabric
	cacheTTL           time.Duration
	subCache           sync.Map                     // orgID -> cachedSlice[*domain.OrgProviderSubscription]
	polCache           sync.Map                     // orgID -> cachedSlice[*domain.OrgModelPolicy]
	ruleCache          sync.Map                     // orgID -> cachedAccessRules
	magCache           sync.Map                     // orgID -> cachedSlice[*domain.ModelAccessGroup]
	quotaPolicyCache   sync.Map                     // orgID -> cachedSlice[*domain.QuotaPolicy]
	tagCache           sync.Map                     // orgID -> cachedSlice[*domain.Tag]
	budgetWindowCache  sync.Map                     // orgID -> cachedSlice[*domain.BudgetWindowLimit]
	endUserCache       map[string]endUserCacheEntry // orgID+"\x00"+externalID -> cached EndUser (bounded LRU)
	endUserCacheOrder  []string
	endUserCacheMu     sync.Mutex
	cacheFlight        singleflight.Group
	invalidationMu     sync.Mutex
	invalidationCancel context.CancelFunc
}

type cachedSlice[T any] struct {
	items     []T
	expiresAt time.Time
}

// maxEndUserCacheEntries bounds the per-process EndUser L1 cache so unbounded
// client-asserted end_user identifiers cannot exhaust memory.
const maxEndUserCacheEntries = 10_000

type endUserCacheEntry struct {
	val       *domain.EndUser
	expiresAt time.Time
}

// getEndUserCache returns a live cached EndUser and evicts it when expired.
func (e *RBACEngine) getEndUserCache(key string, now time.Time) (*domain.EndUser, bool) {
	e.endUserCacheMu.Lock()
	defer e.endUserCacheMu.Unlock()
	entry, ok := e.endUserCache[key]
	if !ok {
		return nil, false
	}
	if !now.Before(entry.expiresAt) {
		delete(e.endUserCache, key)
		e.removeEndUserOrderLocked(key)
		return nil, false
	}
	return entry.val, true
}

// setEndUserCache stores an EndUser and evicts the oldest entries past the bound.
func (e *RBACEngine) setEndUserCache(key string, eu *domain.EndUser, expiresAt time.Time) {
	e.endUserCacheMu.Lock()
	defer e.endUserCacheMu.Unlock()
	if e.endUserCache == nil {
		e.endUserCache = make(map[string]endUserCacheEntry)
	}
	if _, exists := e.endUserCache[key]; !exists {
		e.endUserCacheOrder = append(e.endUserCacheOrder, key)
	}
	e.endUserCache[key] = endUserCacheEntry{val: eu, expiresAt: expiresAt}
	for len(e.endUserCacheOrder) > maxEndUserCacheEntries {
		oldest := e.endUserCacheOrder[0]
		e.endUserCacheOrder = e.endUserCacheOrder[1:]
		delete(e.endUserCache, oldest)
	}
}

func (e *RBACEngine) deleteEndUserCache(key string) {
	e.endUserCacheMu.Lock()
	defer e.endUserCacheMu.Unlock()
	delete(e.endUserCache, key)
	e.removeEndUserOrderLocked(key)
}

func (e *RBACEngine) removeEndUserOrderLocked(key string) {
	for i, k := range e.endUserCacheOrder {
		if k == key {
			e.endUserCacheOrder = append(e.endUserCacheOrder[:i], e.endUserCacheOrder[i+1:]...)
			return
		}
	}
}

// NewRBACEngine creates an RBACEngine backed by repo with a 15-second local policy cache TTL.
func NewRBACEngine(repo RBACStore) *RBACEngine {
	return &RBACEngine{
		repo:         repo,
		cacheTTL:     15 * time.Second,
		endUserCache: make(map[string]endUserCacheEntry),
	}
}

// SetRedis attaches a RedisFabric for L2 caching and cross-pod invalidation of org policies.
func (e *RBACEngine) SetRedis(redisFabric *storage.RedisFabric) {
	e.redis = redisFabric
}

// InvalidateOrgPolicies evicts cached provider subscriptions and model policies for orgID.
func (e *RBACEngine) InvalidateOrgPolicies(ctx context.Context, orgID string) {
	if orgID == "" {
		return
	}
	e.subCache.Delete(orgID)
	e.polCache.Delete(orgID)
	if e.redis != nil {
		_, _ = e.redis.Execute(func(rdb redis.UniversalClient) (any, error) {
			return rdb.Del(ctx, rbacSubsCacheKey(orgID), rbacPoliciesCacheKey(orgID)).Result()
		})
		e.redis.PublishInvalidation(ctx, storage.InvalidationEvent{
			Type:  "rbac_org",
			OrgID: orgID,
		})
	}
}

// InvalidatePolicyScope evicts cached org-scoped governance policies ("rbac_mag", "rbac_quotas", "rbac_tags", "rbac_bw")
// locally, in L2 Redis, and across pods via Pub/Sub.
func (e *RBACEngine) InvalidatePolicyScope(ctx context.Context, scopeType, orgID string) {
	if e == nil || orgID == "" {
		return
	}
	var redisKey string
	switch scopeType {
	case "rbac_mag":
		e.magCache.Delete(orgID)
		redisKey = rbacMAGCacheKey(orgID)
	case "rbac_quotas":
		e.quotaPolicyCache.Delete(orgID)
		redisKey = rbacQuotasCacheKey(orgID)
	case "rbac_tags":
		e.tagCache.Delete(orgID)
		redisKey = rbacTagsCacheKey(orgID)
	case "rbac_bw":
		e.budgetWindowCache.Delete(orgID)
		redisKey = rbacBWCacheKey(orgID)
	default:
		return
	}
	if e.redis != nil {
		if redisKey != "" {
			_, _ = e.redis.Execute(func(rdb redis.UniversalClient) (any, error) {
				return rdb.Del(ctx, redisKey).Result()
			})
		}
		e.redis.PublishInvalidation(ctx, storage.InvalidationEvent{
			Type:  scopeType,
			OrgID: orgID,
		})
	}
}

// HandleInvalidation processes a pub/sub invalidation event for org policies, governance caches, and access rules.
func (e *RBACEngine) HandleInvalidation(ev storage.InvalidationEvent) {
	if ev.OrgID == "" {
		return
	}
	switch ev.Type {
	case "rbac_org", "org":
		e.subCache.Delete(ev.OrgID)
		e.polCache.Delete(ev.OrgID)
		e.ruleCache.Delete(ev.OrgID)
		e.magCache.Delete(ev.OrgID)
		e.quotaPolicyCache.Delete(ev.OrgID)
		e.tagCache.Delete(ev.OrgID)
		e.budgetWindowCache.Delete(ev.OrgID)
	case "rbac_access_rules":
		e.ruleCache.Delete(ev.OrgID)
	case "rbac_mag":
		e.magCache.Delete(ev.OrgID)
	case "rbac_quotas":
		e.quotaPolicyCache.Delete(ev.OrgID)
	case "rbac_tags":
		e.tagCache.Delete(ev.OrgID)
	case "rbac_bw":
		e.budgetWindowCache.Delete(ev.OrgID)
	case "rbac_enduser":
		if ev.EntityID != "" {
			e.deleteEndUserCache(ev.OrgID + "\x00" + ev.EntityID)
		}
	}
}

func rbacSubsCacheKey(orgID string) string {
	return "gw:rbac:subs:" + orgID
}

func rbacPoliciesCacheKey(orgID string) string {
	return "gw:rbac:policies:" + orgID
}

func rbacMAGCacheKey(orgID string) string {
	return "gw:rbac:mag:" + orgID
}

func rbacQuotasCacheKey(orgID string) string {
	return "gw:rbac:quotas:" + orgID
}

func rbacTagsCacheKey(orgID string) string {
	return "gw:rbac:tags:" + orgID
}

func rbacBWCacheKey(orgID string) string {
	return "gw:rbac:bw:" + orgID
}

// normalizeEndpointPath validates and canonicalizes an HTTP endpoint path for RBAC allowlist matching.
// It rejects empty paths, non-rooted paths, traversal segments ("." / ".."), empty segments ("//"),
// backslashes, and NUL bytes, while preserving a single trailing slash for routes like "/mcp/".
func normalizeEndpointPath(rawPath string) (string, bool) {
	if rawPath == "" || !strings.HasPrefix(rawPath, "/") {
		return "", false
	}
	if strings.Contains(rawPath, "//") || strings.Contains(rawPath, "\\") || strings.ContainsRune(rawPath, 0) {
		return "", false
	}
	for seg := range strings.SplitSeq(rawPath, "/") {
		if seg == "." || seg == ".." {
			return "", false
		}
	}
	normalized := stdpath.Clean(rawPath)
	if len(rawPath) > 1 && strings.HasSuffix(rawPath, "/") && !strings.HasSuffix(normalized, "/") {
		normalized += "/"
	}
	if normalized != rawPath {
		return "", false
	}
	return normalized, true
}

// MatchAllowedEndpoints reports whether path matches any exact or wildcard-suffix entry in allowed.
// An empty or nil allowlist fails closed and returns false.
// Non-canonical paths or paths containing traversal segments fail closed.
func MatchAllowedEndpoints(allowed []string, path string) bool {
	cleanPath, ok := normalizeEndpointPath(path)
	if !ok {
		return false
	}
	for _, pattern := range allowed {
		if pattern == "*" || pattern == cleanPath {
			return true
		}
		if prefix, ok := strings.CutSuffix(pattern, "*"); ok && strings.HasPrefix(cleanPath, prefix) {
			return true
		}
	}
	return false
}

// AuthorizeEndpoint checks whether the authenticated Virtual Key is permitted to call the HTTP endpoint path.
func (e *RBACEngine) AuthorizeEndpoint(idCtx *domain.IdentityContext, path string) error {
	if idCtx == nil {
		return &domain.GatewayError{
			StatusCode: http.StatusUnauthorized,
			Type:       domain.ErrorTypeAuthentication,
			Code:       "unauthenticated",
			Message:    "No identity context present on request",
		}
	}
	if MatchAllowedEndpoints(idCtx.AllowedEndpoints, path) {
		return nil
	}
	return &domain.GatewayError{
		StatusCode: http.StatusForbidden,
		Type:       domain.ErrorTypePermission,
		Code:       "endpoint_not_allowed",
		Message:    fmt.Sprintf("Virtual key %s is not permitted to access endpoint %s", idCtx.KeyPrefix, path),
	}
}

func isSelfIdentityOperatorRoute(method, path string) bool {
	if path == "/auth/me" {
		return method == http.MethodGet || method == http.MethodHead || method == http.MethodOptions
	}
	return path == "/auth/logout" && method == http.MethodPost
}

func isReadOnlyHTTPMethod(method string) bool {
	return method == http.MethodGet || method == http.MethodHead || method == http.MethodOptions
}

// AuthorizeOperatorEndpoint enforces virtual-key endpoint allowlists and read-only HTTP method restrictions
// on Control Plane, auth, and self-service routes. Non-virtual-key operators (master key, OIDC JWT, sessions)
// carry a nil EndpointPolicy and are unaffected.
func AuthorizeOperatorEndpoint(op *domain.OperatorContext, method, path string) *domain.GatewayError {
	if op == nil {
		return nil
	}
	cleanPath, ok := normalizeEndpointPath(path)
	if !ok {
		return &domain.GatewayError{
			StatusCode: http.StatusForbidden,
			Type:       domain.ErrorTypePermission,
			Code:       "invalid_endpoint_path",
			Message:    "Request endpoint path is invalid or contains disallowed traversal segments",
		}
	}
	if op.SessionScope == SessionScopeCLIApproval {
		if isSelfIdentityOperatorRoute(method, cleanPath) || (method == http.MethodPost && strings.HasPrefix(cleanPath, "/auth/cli/complete/")) {
			return nil
		}
		return &domain.GatewayError{
			StatusCode: http.StatusForbidden,
			Type:       domain.ErrorTypePermission,
			Code:       "cli_approval_scope_required",
			Message:    "CLI approval session is only permitted on CLI login approval endpoints",
		}
	}
	if op.EndpointPolicy == nil {
		return nil
	}
	// Self-identity and logout remain permitted for authenticated virtual-key operators so Web UI
	// console unlock (/auth/me) and sign-out (/auth/logout) continue to work with management/read_only keys.
	if isSelfIdentityOperatorRoute(method, cleanPath) {
		return nil
	}
	// Un-narrowed management keys (retaining full /admin/v1/* or * scope) retain /v1/self/* access;
	// narrowed management keys (e.g. ["/admin/v1/keys"] or []) must match the target path explicitly.
	isSelfPath := cleanPath == "/v1/self" || strings.HasPrefix(cleanPath, "/v1/self/")
	allowed := MatchAllowedEndpoints(op.EndpointPolicy.AllowedEndpoints, cleanPath)
	if !allowed && isSelfPath && op.EndpointPolicy.KeyType == domain.KeyTypeManagement &&
		MatchAllowedEndpoints(op.EndpointPolicy.AllowedEndpoints, "/admin/v1/*") {
		allowed = true
	}
	if !allowed {
		return &domain.GatewayError{
			StatusCode: http.StatusForbidden,
			Type:       domain.ErrorTypePermission,
			Code:       "endpoint_not_allowed",
			Message:    fmt.Sprintf("Virtual key %s is not permitted to access endpoint %s", op.EndpointPolicy.KeyPrefix, cleanPath),
		}
	}
	if op.EndpointPolicy.KeyType == domain.KeyTypeReadOnly && !isReadOnlyHTTPMethod(method) {
		return &domain.GatewayError{
			StatusCode: http.StatusForbidden,
			Type:       domain.ErrorTypePermission,
			Code:       "read_only_role",
			Message:    "Read-only virtual key cannot invoke mutating HTTP method " + method,
		}
	}
	return nil
}

func normalizeAuthzContext(ctx context.Context) context.Context {
	if ctx == nil {
		return context.Background()
	}
	return ctx
}

// AuthorizeRequestedModel verifies Virtual Key, Project, Team Member, Team, and dynamic access group model allowlists
// for the requested model or smart alias, and enforces project model quota declaration requirements when configured.
func (e *RBACEngine) AuthorizeRequestedModel(ctx context.Context, idCtx *domain.IdentityContext, requestedModel string) error {
	_, err := e.AuthorizeRequestedModelWithEval(ctx, idCtx, requestedModel)
	return err
}

// AuthorizeRequestedModelWithEval enforces AuthorizeRequestedModel and returns the ModelAccessGroupEvaluation
// computed during authorization so downstream quota descriptor builders can reuse it with zero extra lookups.
func (e *RBACEngine) AuthorizeRequestedModelWithEval(ctx context.Context, idCtx *domain.IdentityContext, requestedModel string) (ModelAccessGroupEvaluation, error) {
	ctx = normalizeAuthzContext(ctx)
	if idCtx == nil {
		return ModelAccessGroupEvaluation{}, &domain.GatewayError{
			StatusCode: http.StatusUnauthorized,
			Type:       domain.ErrorTypeAuthentication,
			Code:       "unauthenticated",
			Message:    "No identity context present on request",
		}
	}
	r := evaluateStaticModelRestrictions(idCtx, requestedModel)
	accessGroups, dynamicAllowedModels := e.resolveDynamicModelAccess(ctx, idCtx, r)

	magEval, err := e.evaluateModelAccessGroupsForAuthz(ctx, idCtx, requestedModel, accessGroups)
	if err != nil {
		return ModelAccessGroupEvaluation{}, err
	}
	if magEval.GatedByGroup && !magEval.MatchedGatedGroup {
		return magEval, &domain.GatewayError{
			StatusCode: http.StatusForbidden,
			Type:       domain.ErrorTypePermission,
			Code:       "model_access_group_denied",
			Message:    fmt.Sprintf("Identity %s is not a member of any model access group authorizing model %q", idCtx.KeyPrefix, requestedModel),
		}
	}
	if err := checkModelRestrictions(idCtx, requestedModel, r, dynamicAllowedModels, magEval); err != nil {
		return magEval, err
	}
	if idCtx.ProjectID != "" && idCtx.ProjectEnforceModelQuota && !e.hasDeclaredProjectModelQuota(ctx, idCtx, requestedModel) {
		return magEval, &domain.GatewayError{
			StatusCode: http.StatusForbidden,
			Type:       domain.ErrorTypePermission,
			Code:       "project_model_quota_required",
			Message:    fmt.Sprintf("Project %q requires positive model RPM/TPM quota limits for key %s before admitting model %q", idCtx.ProjectID, idCtx.KeyPrefix, requestedModel),
		}
	}
	return magEval, nil
}

type staticModelRestrictions struct {
	key          bool
	project      bool
	member       bool
	team         bool
	allowDynamic bool
}

func (r staticModelRestrictions) any() bool {
	return r.key || r.project || r.member || r.team
}

func evaluateStaticModelRestrictions(idCtx *domain.IdentityContext, requestedModel string) staticModelRestrictions {
	keyRestricted := len(idCtx.KeyAllowedModels) > 0 && !matchesModelAllowlist(idCtx.KeyAllowedModels, requestedModel)
	projectRestricted := len(idCtx.ProjectAllowedModels) > 0 && !matchesModelAllowlist(idCtx.ProjectAllowedModels, requestedModel)
	memberRestricted := len(idCtx.TeamMemberAllowedModels) > 0 && !matchesModelAllowlist(idCtx.TeamMemberAllowedModels, requestedModel)
	teamRestricted := len(idCtx.TeamAllowedModels) > 0 && !matchesModelAllowlist(idCtx.TeamAllowedModels, requestedModel)
	return staticModelRestrictions{
		key:          keyRestricted,
		project:      projectRestricted,
		member:       memberRestricted,
		team:         teamRestricted,
		allowDynamic: !projectRestricted && !memberRestricted && idCtx.DelegatedUserID == "" && idCtx.DelegatedTeamID == "",
	}
}

func (e *RBACEngine) resolveDynamicModelAccess(ctx context.Context, idCtx *domain.IdentityContext, r staticModelRestrictions) ([]string, []string) {
	accessGroups := idCtx.AccessGroups
	dynamicAllowedModels := idCtx.DynamicAllowedModels
	if e == nil || idCtx.DelegatedUserID != "" || idCtx.DelegatedTeamID != "" {
		return accessGroups, dynamicAllowedModels
	}
	needsEval := len(accessGroups) == 0 || (r.allowDynamic && len(dynamicAllowedModels) == 0 && (r.key || r.team))
	if !needsEval {
		return accessGroups, dynamicAllowedModels
	}
	eval, err := e.EvaluateIdentityAccessRules(ctx, idCtx)
	if err != nil {
		return accessGroups, dynamicAllowedModels
	}
	if len(accessGroups) == 0 && len(eval.AccessGroups) > 0 {
		accessGroups = eval.AccessGroups
	}
	if r.allowDynamic && len(dynamicAllowedModels) == 0 && len(eval.AllowedModels) > 0 {
		dynamicAllowedModels = eval.AllowedModels
	}
	return accessGroups, dynamicAllowedModels
}

func (e *RBACEngine) evaluateModelAccessGroupsForAuthz(
	ctx context.Context,
	idCtx *domain.IdentityContext,
	requestedModel string,
	accessGroups []string,
) (ModelAccessGroupEvaluation, error) {
	if e == nil || e.repo == nil {
		return ModelAccessGroupEvaluation{}, nil
	}
	eval, err := e.EvaluateModelAccessGroupsWithCache(ctx, idCtx, requestedModel, accessGroups)
	if err != nil {
		return ModelAccessGroupEvaluation{}, &domain.GatewayError{
			StatusCode: http.StatusServiceUnavailable,
			Type:       domain.ErrorTypeServer,
			Code:       "model_access_group_unavailable",
			Message:    "Unable to evaluate model access group policies",
			Retryable:  true,
		}
	}
	return eval, nil
}

func checkModelRestrictions(
	idCtx *domain.IdentityContext,
	requestedModel string,
	r staticModelRestrictions,
	dynamicAllowedModels []string,
	magEval ModelAccessGroupEvaluation,
) error {
	if !r.any() {
		return nil
	}
	if isDynamicallyAuthorizedForModel(r, dynamicAllowedModels, requestedModel, magEval) {
		return nil
	}
	return modelRestrictionError(idCtx, requestedModel, r)
}

func isDynamicallyAuthorizedForModel(
	r staticModelRestrictions,
	dynamicAllowedModels []string,
	requestedModel string,
	magEval ModelAccessGroupEvaluation,
) bool {
	if r.allowDynamic && len(dynamicAllowedModels) > 0 && matchesModelAllowlist(dynamicAllowedModels, requestedModel) {
		return true
	}
	return (!r.key || magEval.GrantedForKey) &&
		(!r.project || magEval.GrantedForProject) &&
		(!r.member || magEval.GrantedForMember) &&
		(!r.team || magEval.GrantedForTeam) &&
		magEval.GrantedForAny
}

func modelRestrictionError(idCtx *domain.IdentityContext, requestedModel string, r staticModelRestrictions) error {
	if r.key {
		return &domain.GatewayError{
			StatusCode: http.StatusForbidden,
			Type:       domain.ErrorTypePermission,
			Code:       "key_model_restricted",
			Message:    fmt.Sprintf("Virtual key %s is not authorized to use model %q", idCtx.KeyPrefix, requestedModel),
		}
	}
	if r.project {
		return &domain.GatewayError{
			StatusCode: http.StatusForbidden,
			Type:       domain.ErrorTypePermission,
			Code:       "project_model_restricted",
			Message:    fmt.Sprintf("Project %q is not authorized to use model %q", idCtx.ProjectID, requestedModel),
		}
	}
	if r.member {
		return &domain.GatewayError{
			StatusCode: http.StatusForbidden,
			Type:       domain.ErrorTypePermission,
			Code:       "team_member_model_restricted",
			Message:    fmt.Sprintf("Team member is not authorized to use model %q", requestedModel),
		}
	}
	return &domain.GatewayError{
		StatusCode: http.StatusForbidden,
		Type:       domain.ErrorTypePermission,
		Code:       "team_model_restricted",
		Message:    fmt.Sprintf("Team is not authorized to use model %q", requestedModel),
	}
}

func (e *RBACEngine) hasDeclaredProjectModelQuota(ctx context.Context, idCtx *domain.IdentityContext, requestedModel string) bool {
	if idCtx == nil {
		return false
	}
	if idCtx.KeyRPMLimit > 0 || idCtx.KeyTPMLimit > 0 {
		return true
	}
	if e == nil {
		return false
	}
	policies, err := e.GetCachedQuotaPolicies(normalizeAuthzContext(ctx), idCtx.OrgID)
	if err != nil {
		return false
	}
	for _, qp := range policies {
		if quotaPolicyCoversProjectModel(qp, idCtx, requestedModel) {
			return true
		}
	}
	return false
}

func quotaPolicyCoversProjectModel(qp *domain.QuotaPolicy, idCtx *domain.IdentityContext, requestedModel string) bool {
	if qp == nil || !qp.IsActive {
		return false
	}
	matchesScope := ((qp.ScopeType == domain.QuotaScopeProject || qp.ScopeType == domain.QuotaScopeModelPerProject) && qp.ScopeID == idCtx.ProjectID) ||
		(qp.ScopeType == domain.QuotaScopeModelPerKey && idCtx.VirtualKeyID != "" && qp.ScopeID == idCtx.VirtualKeyID)
	if !matchesScope {
		return false
	}
	pattern := strings.TrimSpace(qp.ModelPattern)
	if pattern != "" && pattern != "*" && !matchesModelAllowlist([]string{pattern}, requestedModel) {
		return false
	}
	return qp.RPMLimit > 0 || qp.TPMLimit > 0 || qp.ITPMLimit > 0 || qp.OTPMLimit > 0 || qp.TPDLimit > 0
}

// AuthorizeMCPServer checks 3-state RBAC allowlists across Key -> Project -> Team scopes
// plus unified dynamic Access Group grants for the requested MCP server slug.
func (e *RBACEngine) AuthorizeMCPServer(idCtx *domain.IdentityContext, serverSlug string) error {
	if idCtx == nil {
		return &domain.GatewayError{
			StatusCode: http.StatusUnauthorized,
			Type:       domain.ErrorTypeAuthentication,
			Code:       "unauthenticated",
			Message:    "No identity context present on request",
		}
	}
	if !domain.CheckAllowlist3StateHierarchy(
		serverSlug,
		idCtx.DynamicAllowedMCPServers,
		nil,
		idCtx.KeyAllowedMCPServers,
		idCtx.ProjectAllowedMCPServers,
		idCtx.TeamAllowedMCPServers,
	) {
		return &domain.GatewayError{
			StatusCode: http.StatusForbidden,
			Type:       domain.ErrorTypePermission,
			Code:       "mcp_server_restricted",
			Message:    fmt.Sprintf("Virtual key %s is not authorized to access MCP server %q", idCtx.KeyPrefix, serverSlug),
		}
	}
	return nil
}

// AuthorizeMCPTool checks 3-state positive tool allowlists across Key -> Project -> Team scopes
// plus unified dynamic Access Group grants. Patterns support "*", exact "server:tool", exact "tool",
// "server:*", and prefix wildcards ("server:read_*", "read_*").
func (e *RBACEngine) AuthorizeMCPTool(idCtx *domain.IdentityContext, serverSlug, toolName string) error {
	if idCtx == nil {
		return &domain.GatewayError{
			StatusCode: http.StatusUnauthorized,
			Type:       domain.ErrorTypeAuthentication,
			Code:       "unauthenticated",
			Message:    "No identity context present on request",
		}
	}
	qualified := strings.TrimSpace(toolName)
	if slug := strings.TrimSpace(serverSlug); slug != "" && qualified != "" {
		qualified = slug + ":" + qualified
	}
	matcher := func(pattern, _ string) bool {
		return matchMCPToolPattern(pattern, serverSlug, toolName)
	}
	if !domain.CheckAllowlist3StateHierarchy(
		qualified,
		idCtx.DynamicAllowedMCPTools,
		matcher,
		idCtx.KeyAllowedMCPTools,
		idCtx.ProjectAllowedMCPTools,
		idCtx.TeamAllowedMCPTools,
	) {
		return &domain.GatewayError{
			StatusCode: http.StatusForbidden,
			Type:       domain.ErrorTypePermission,
			Code:       "mcp_tool_restricted",
			Message:    fmt.Sprintf("Virtual key %s is not authorized to invoke MCP tool %q on server %q", idCtx.KeyPrefix, toolName, serverSlug),
		}
	}
	return nil
}

// AuthorizeMCPToolset checks 3-state allowlists across Key -> Project -> Team scopes for an MCP toolset slug.
func (e *RBACEngine) AuthorizeMCPToolset(idCtx *domain.IdentityContext, toolsetSlug string) error {
	if idCtx == nil {
		return &domain.GatewayError{
			StatusCode: http.StatusUnauthorized,
			Type:       domain.ErrorTypeAuthentication,
			Code:       "unauthenticated",
			Message:    "No identity context present on request",
		}
	}
	if !domain.CheckAllowlist3StateHierarchy(
		toolsetSlug,
		nil,
		nil,
		idCtx.KeyAllowedMCPToolsets,
		idCtx.ProjectAllowedMCPToolsets,
		idCtx.TeamAllowedMCPToolsets,
	) {
		return &domain.GatewayError{
			StatusCode: http.StatusForbidden,
			Type:       domain.ErrorTypePermission,
			Code:       "mcp_toolset_restricted",
			Message:    fmt.Sprintf("Virtual key %s is not authorized to access MCP toolset %q", idCtx.KeyPrefix, toolsetSlug),
		}
	}
	return nil
}

func matchMCPToolPattern(pattern, serverSlug, toolName string) bool {
	p := strings.TrimSpace(pattern)
	if p == "" {
		return false
	}
	if p == "*" {
		return true
	}
	serverSlug = strings.TrimSpace(serverSlug)
	toolName = strings.TrimSpace(toolName)
	if patServer, patTool, hasColon := strings.Cut(p, ":"); hasColon {
		patServer = strings.TrimSpace(patServer)
		patTool = strings.TrimSpace(patTool)
		if patServer == "" || patTool == "" {
			return false
		}
		if patServer != "*" && patServer != serverSlug {
			return false
		}
		return matchMCPToolName(patTool, toolName)
	}
	return matchMCPToolName(p, toolName)
}

func matchMCPToolName(pattern, toolName string) bool {
	if pattern == "*" || pattern == toolName {
		return true
	}
	if prefix, ok := strings.CutSuffix(pattern, "*"); ok {
		return strings.HasPrefix(toolName, prefix)
	}
	return false
}

// AuthorizeA2AAgent checks 3-state RBAC allowlists across Key -> Project -> Team scopes
// plus unified dynamic Access Group grants for the requested A2A agent slug.
func (e *RBACEngine) AuthorizeA2AAgent(idCtx *domain.IdentityContext, agentSlug string) error {
	if idCtx == nil {
		return &domain.GatewayError{
			StatusCode: http.StatusUnauthorized,
			Type:       domain.ErrorTypeAuthentication,
			Code:       "unauthenticated",
			Message:    "No identity context present on request",
		}
	}
	if !domain.CheckAllowlist3StateHierarchy(
		agentSlug,
		idCtx.DynamicAllowedA2AAgents,
		nil,
		idCtx.KeyAllowedA2AAgents,
		idCtx.ProjectAllowedA2AAgents,
		idCtx.TeamAllowedA2AAgents,
	) {
		return &domain.GatewayError{
			StatusCode: http.StatusForbidden,
			Type:       domain.ErrorTypePermission,
			Code:       "a2a_agent_restricted",
			Message:    fmt.Sprintf("Virtual key %s is not authorized to interact with A2A agent %q", idCtx.KeyPrefix, agentSlug),
		}
	}
	return nil
}

// AuthorizeClientApp checks 3-state RBAC allowlists for client applications.
func (e *RBACEngine) AuthorizeClientApp(idCtx *domain.IdentityContext, clientApp string) error {
	if idCtx == nil || clientApp == "" {
		return nil
	}
	if !domain.CheckAllowlist3State(idCtx.KeyAllowedClientApps, idCtx.TeamAllowedClientApps, clientApp) {
		return &domain.GatewayError{
			StatusCode: http.StatusForbidden,
			Type:       domain.ErrorTypePermission,
			Code:       "client_app_restricted",
			Message:    fmt.Sprintf("Client application %q is not authorized for virtual key %s", clientApp, idCtx.KeyPrefix),
		}
	}
	return nil
}

// AuthorizeDeployment enforces Layer 2 (Org Provider Subscription) and Layer 3 (Org Model Availability Policy)
// for a concrete Deployment before dispatching an upstream call.
func (e *RBACEngine) AuthorizeDeployment(ctx context.Context, orgID string, dep *domain.Deployment) error {
	if dep == nil || dep.GlobalModel == nil {
		return nil
	}

	// Layer 2: Check Organization Provider Subscription
	subs, err := e.getOrgProviderSubscriptions(ctx, orgID)
	if err != nil {
		return &domain.GatewayError{
			StatusCode: http.StatusInternalServerError,
			Type:       domain.ErrorTypeServer,
			Code:       "auth_repository_error",
			Message:    "Failed to verify organization provider subscriptions: " + err.Error(),
		}
	}
	if len(subs) > 0 {
		subscribed := false
		for _, s := range subs {
			if s.Provider == dep.GlobalModel.Provider && s.IsEnabled {
				subscribed = true
				break
			}
		}
		if !subscribed {
			return &domain.GatewayError{
				StatusCode: http.StatusForbidden,
				Type:       domain.ErrorTypePermission,
				Code:       "provider_not_subscribed",
				Message:    fmt.Sprintf("Organization is not subscribed to provider %q", dep.GlobalModel.Provider),
			}
		}
	}

	// Layer 3: Check Organization Model Policy
	policies, err := e.getOrgModelPolicies(ctx, orgID)
	if err != nil {
		return &domain.GatewayError{
			StatusCode: http.StatusInternalServerError,
			Type:       domain.ErrorTypeServer,
			Code:       "auth_repository_error",
			Message:    "Failed to verify organization model policies: " + err.Error(),
		}
	}
	if len(policies) > 0 {
		for _, p := range policies {
			if p.GlobalModelID == dep.GlobalModel.ID && !p.IsEnabled {
				return &domain.GatewayError{
					StatusCode: http.StatusForbidden,
					Type:       domain.ErrorTypePermission,
					Code:       "model_disabled_by_org_policy",
					Message:    fmt.Sprintf("Model %q is disabled by organization model policy", dep.GlobalModel.ID),
				}
			}
		}
	}
	return nil
}

func getOrLoadCached[T any](
	ctx context.Context,
	redisFabric *storage.RedisFabric,
	cacheTTL time.Duration,
	cache *sync.Map,
	orgID, redisKey string,
	loader func(context.Context, string) ([]T, error),
) ([]T, error) {
	now := time.Now().UTC()
	if val, ok := cache.Load(orgID); ok {
		entry := val.(cachedSlice[T])
		if now.Before(entry.expiresAt) {
			return entry.items, nil
		}
		cache.Delete(orgID)
	}
	if items, ok := loadSliceFromRedis[T](ctx, redisFabric, redisKey); ok {
		cache.Store(orgID, cachedSlice[T]{items: items, expiresAt: now.Add(cacheTTL)})
		return items, nil
	}
	items, err := loader(ctx, orgID)
	if err != nil {
		return nil, err
	}
	if redisFabric != nil {
		if b, mErr := json.Marshal(items); mErr == nil {
			_, _ = redisFabric.Execute(func(rdb redis.UniversalClient) (any, error) {
				return rdb.Set(ctx, redisKey, b, cacheTTL).Result()
			})
		}
	}
	cache.Store(orgID, cachedSlice[T]{items: items, expiresAt: now.Add(cacheTTL)})
	return items, nil
}

func loadSliceFromRedis[T any](ctx context.Context, redisFabric *storage.RedisFabric, redisKey string) ([]T, bool) {
	if redisFabric == nil {
		return nil, false
	}
	res, err := redisFabric.Execute(func(rdb redis.UniversalClient) (any, error) {
		return rdb.Get(ctx, redisKey).Result()
	})
	if err != nil {
		return nil, false
	}
	jsonStr, ok := res.(string)
	if !ok || jsonStr == "" {
		return nil, false
	}
	var items []T
	if json.Unmarshal([]byte(jsonStr), &items) != nil {
		return nil, false
	}
	return items, true
}

func (e *RBACEngine) getOrgProviderSubscriptions(ctx context.Context, orgID string) ([]*domain.OrgProviderSubscription, error) {
	return getOrLoadCached(ctx, e.redis, e.cacheTTL, &e.subCache, orgID, rbacSubsCacheKey(orgID), e.repo.GetOrgProviderSubscriptions)
}

func (e *RBACEngine) getOrgModelPolicies(ctx context.Context, orgID string) ([]*domain.OrgModelPolicy, error) {
	return getOrLoadCached(ctx, e.redis, e.cacheTTL, &e.polCache, orgID, rbacPoliciesCacheKey(orgID), e.repo.GetOrgModelPolicies)
}

// AuthorizeAdminAction enforces operator RBAC, organization isolation, and read-only viewer restrictions
// across Control Plane (/admin/v1/*) operations.
func AuthorizeAdminAction(op *domain.OperatorContext, targetOrgID string, write bool) error {
	if op == nil {
		return &domain.GatewayError{
			StatusCode: http.StatusUnauthorized,
			Type:       domain.ErrorTypeAuthentication,
			Code:       "unauthenticated",
			Message:    "No operator context present on request",
		}
	}

	switch op.Role {
	case domain.OperatorRolePlatformAdmin:
		return nil
	case domain.OperatorRoleOrgAdmin:
		if targetOrgID == "" {
			return &domain.GatewayError{
				StatusCode: http.StatusForbidden,
				Type:       domain.ErrorTypePermission,
				Code:       "platform_admin_required",
				Message:    "Platform admin role is required for global or cross-organization operations",
			}
		}
		if op.OrgID == "" || targetOrgID != op.OrgID {
			return &domain.GatewayError{
				StatusCode: http.StatusForbidden,
				Type:       domain.ErrorTypePermission,
				Code:       "cross_org_access_denied",
				Message:    fmt.Sprintf("Operator in organization %q is not authorized to access organization %q", op.OrgID, targetOrgID),
			}
		}
		return nil
	case domain.OperatorRoleOrgViewer:
		if write {
			return &domain.GatewayError{
				StatusCode: http.StatusForbidden,
				Type:       domain.ErrorTypePermission,
				Code:       "read_only_role",
				Message:    "Role org_viewer is read-only and cannot perform write operations",
			}
		}
		if targetOrgID == "" {
			return &domain.GatewayError{
				StatusCode: http.StatusForbidden,
				Type:       domain.ErrorTypePermission,
				Code:       "platform_admin_required",
				Message:    "Platform admin role is required for global or cross-organization operations",
			}
		}
		if op.OrgID == "" || targetOrgID != op.OrgID {
			return &domain.GatewayError{
				StatusCode: http.StatusForbidden,
				Type:       domain.ErrorTypePermission,
				Code:       "cross_org_access_denied",
				Message:    fmt.Sprintf("Operator in organization %q is not authorized to access organization %q", op.OrgID, targetOrgID),
			}
		}
		return nil
	case domain.OperatorRoleTeamAdmin:
		return &domain.GatewayError{
			StatusCode: http.StatusForbidden,
			Type:       domain.ErrorTypePermission,
			Code:       "insufficient_permissions",
			Message:    "Operator role \"team_admin\" is not authorized for organization-wide or platform control plane operations",
		}
	default:
		return &domain.GatewayError{
			StatusCode: http.StatusForbidden,
			Type:       domain.ErrorTypePermission,
			Code:       "insufficient_permissions",
			Message:    fmt.Sprintf("Operator role %q is not authorized for control plane access", op.Role),
		}
	}
}

// AuthorizeTeamAdminAction enforces team-scoped Control Plane RBAC.
// Platform admins, org admins (within own org), and org viewers (read-only within own org)
// follow AuthorizeAdminAction semantics; team_admin operators strictly require
// op.OrgID == targetOrgID && op.TeamID != "" && op.TeamID == targetTeamID.
func AuthorizeTeamAdminAction(op *domain.OperatorContext, targetOrgID, targetTeamID string, write bool) error {
	if op == nil {
		return &domain.GatewayError{
			StatusCode: http.StatusUnauthorized,
			Type:       domain.ErrorTypeAuthentication,
			Code:       "unauthenticated",
			Message:    "No operator context present on request",
		}
	}

	switch op.Role {
	case domain.OperatorRolePlatformAdmin, domain.OperatorRoleOrgAdmin, domain.OperatorRoleOrgViewer:
		return AuthorizeAdminAction(op, targetOrgID, write)
	case domain.OperatorRoleTeamAdmin:
		if op.OrgID == "" || targetOrgID == "" || op.OrgID != targetOrgID {
			return &domain.GatewayError{
				StatusCode: http.StatusForbidden,
				Type:       domain.ErrorTypePermission,
				Code:       "cross_org_access_denied",
				Message:    fmt.Sprintf("Operator in organization %q is not authorized to access organization %q", op.OrgID, targetOrgID),
			}
		}
		if op.TeamID == "" {
			return &domain.GatewayError{
				StatusCode: http.StatusForbidden,
				Type:       domain.ErrorTypePermission,
				Code:       "team_scope_required",
				Message:    "Operator with role team_admin must be scoped to an active team",
			}
		}
		if targetTeamID == "" || op.TeamID != targetTeamID {
			return &domain.GatewayError{
				StatusCode: http.StatusForbidden,
				Type:       domain.ErrorTypePermission,
				Code:       "cross_team_access_denied",
				Message:    fmt.Sprintf("Operator in team %q is not authorized to access team %q", op.TeamID, targetTeamID),
			}
		}
		return nil
	default:
		return &domain.GatewayError{
			StatusCode: http.StatusForbidden,
			Type:       domain.ErrorTypePermission,
			Code:       "insufficient_permissions",
			Message:    fmt.Sprintf("Operator role %q is not authorized for control plane access", op.Role),
		}
	}
}

// MatchesModelPattern reports whether target matches pattern where '*' matches zero or more
// arbitrary characters (linear-time two-pointer scan, safe against regex backtracking).
func MatchesModelPattern(pattern, target string) bool {
	if pattern == "" {
		return false
	}
	if pattern == "*" {
		return true
	}
	if !strings.Contains(pattern, "*") {
		return pattern == target
	}
	pi, ti := 0, 0
	starIdx, matchIdx := -1, 0
	for ti < len(target) {
		if pi < len(pattern) && pattern[pi] == target[ti] {
			pi++
			ti++
		} else if pi < len(pattern) && pattern[pi] == '*' {
			starIdx = pi
			matchIdx = ti
			pi++
		} else if starIdx != -1 {
			pi = starIdx + 1
			matchIdx++
			ti = matchIdx
		} else {
			return false
		}
	}
	for pi < len(pattern) && pattern[pi] == '*' {
		pi++
	}
	return pi == len(pattern)
}

func matchesModelAllowlist(allowed []string, target string) bool {
	for _, item := range allowed {
		if MatchesModelPattern(item, target) {
			return true
		}
	}
	return false
}

func loadOrgCachedSlice[T any](
	ctx context.Context,
	e *RBACEngine,
	cache *sync.Map,
	flightPrefix string,
	redisKey string,
	orgID string,
	fetcher func(context.Context) ([]T, error),
) ([]T, error) {
	ctx = normalizeAuthzContext(ctx)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if e == nil || orgID == "" {
		return fetcher(ctx)
	}
	now := time.Now().UTC()
	if val, ok := cache.Load(orgID); ok {
		entry := val.(cachedSlice[T])
		if now.Before(entry.expiresAt) {
			return entry.items, nil
		}
		cache.Delete(orgID)
	}
	val, err, _ := e.cacheFlight.Do(flightPrefix+":"+orgID, func() (any, error) {
		now := time.Now().UTC()
		if val, ok := cache.Load(orgID); ok {
			entry := val.(cachedSlice[T])
			if now.Before(entry.expiresAt) {
				return entry.items, nil
			}
			cache.Delete(orgID)
		}
		if e.redis != nil && redisKey != "" {
			res, rErr := e.redis.Execute(func(rdb redis.UniversalClient) (any, error) {
				return rdb.Get(ctx, redisKey).Result()
			})
			if rErr == nil {
				if jsonStr, ok := res.(string); ok && jsonStr != "" {
					var items []T
					if json.Unmarshal([]byte(jsonStr), &items) == nil {
						cache.Store(orgID, cachedSlice[T]{items: items, expiresAt: now.Add(e.cacheTTL)})
						return items, nil
					}
				}
			}
		}
		items, fErr := fetcher(ctx)
		if fErr != nil {
			return nil, fErr
		}
		if e.redis != nil && redisKey != "" {
			if b, mErr := json.Marshal(items); mErr == nil {
				_, _ = e.redis.Execute(func(rdb redis.UniversalClient) (any, error) {
					return rdb.Set(ctx, redisKey, b, e.cacheTTL).Result()
				})
			}
		}
		cache.Store(orgID, cachedSlice[T]{items: items, expiresAt: now.Add(e.cacheTTL)})
		return items, nil
	})
	if err != nil {
		return nil, err
	}
	out, _ := val.([]T)
	return out, nil
}

// GetCachedModelAccessGroups returns active org-scoped ModelAccessGroups from L1/L2 cache or storage.
func (e *RBACEngine) GetCachedModelAccessGroups(ctx context.Context, orgID string) ([]*domain.ModelAccessGroup, error) {
	if e == nil || e.repo == nil || orgID == "" {
		return nil, nil
	}
	magRepo, ok := e.repo.(storage.ModelAccessGroupRepository)
	if !ok || magRepo == nil {
		return nil, nil
	}
	return loadOrgCachedSlice(ctx, e, &e.magCache, "mag", rbacMAGCacheKey(orgID), orgID, func(lookupCtx context.Context) ([]*domain.ModelAccessGroup, error) {
		groups, err := magRepo.ListModelAccessGroups(lookupCtx, storage.ModelAccessGroupFilter{
			OrgID:      orgID,
			ActiveOnly: true,
		})
		if err != nil || len(groups) == 0 {
			return groups, err
		}
		needsMemberHydration := false
		for _, g := range groups {
			if g != nil && g.Members == nil {
				needsMemberHydration = true
				break
			}
		}
		if needsMemberHydration {
			if members, memErr := magRepo.ListModelAccessGroupMembersByOrg(lookupCtx, orgID); memErr == nil {
				byGroup := make(map[string][]*domain.ModelAccessGroupMember)
				for _, m := range members {
					if m != nil && m.GroupID != "" {
						byGroup[m.GroupID] = append(byGroup[m.GroupID], m)
					}
				}
				for _, g := range groups {
					if g != nil && g.Members == nil {
						if list := byGroup[g.ID]; list != nil {
							g.Members = list
						} else {
							g.Members = []*domain.ModelAccessGroupMember{}
						}
					}
				}
			}
		}
		return groups, nil
	})
}

// GetCachedQuotaPolicies returns active org-scoped QuotaPolicies from L1/L2 cache or storage.
func (e *RBACEngine) GetCachedQuotaPolicies(ctx context.Context, orgID string) ([]*domain.QuotaPolicy, error) {
	if e == nil || e.repo == nil || orgID == "" {
		return nil, nil
	}
	qpRepo, ok := e.repo.(storage.QuotaPolicyRepository)
	if !ok || qpRepo == nil {
		return nil, nil
	}
	return loadOrgCachedSlice(ctx, e, &e.quotaPolicyCache, "qp", rbacQuotasCacheKey(orgID), orgID, func(lookupCtx context.Context) ([]*domain.QuotaPolicy, error) {
		return qpRepo.ListQuotaPolicies(lookupCtx, storage.QuotaPolicyFilter{
			OrgID:      orgID,
			ActiveOnly: true,
		})
	})
}

// GetCachedTags returns org-scoped Tags from L1/L2 cache or storage.
func (e *RBACEngine) GetCachedTags(ctx context.Context, orgID string) ([]*domain.Tag, error) {
	if e == nil || e.repo == nil || orgID == "" {
		return nil, nil
	}
	tagRepo, ok := e.repo.(storage.TagRepository)
	if !ok || tagRepo == nil {
		return nil, nil
	}
	return loadOrgCachedSlice(ctx, e, &e.tagCache, "tag", rbacTagsCacheKey(orgID), orgID, func(lookupCtx context.Context) ([]*domain.Tag, error) {
		return tagRepo.ListTags(lookupCtx, storage.TagFilter{OrgID: orgID})
	})
}

// GetCachedBudgetWindowLimits returns org-scoped BudgetWindowLimits from L1/L2 cache or storage.
func (e *RBACEngine) GetCachedBudgetWindowLimits(ctx context.Context, orgID string) ([]*domain.BudgetWindowLimit, error) {
	if e == nil || e.repo == nil || orgID == "" {
		return nil, nil
	}
	bwRepo, ok := e.repo.(storage.BudgetWindowRepository)
	if !ok || bwRepo == nil {
		return nil, nil
	}
	return loadOrgCachedSlice(ctx, e, &e.budgetWindowCache, "bw", rbacBWCacheKey(orgID), orgID, func(lookupCtx context.Context) ([]*domain.BudgetWindowLimit, error) {
		return bwRepo.ListBudgetWindowLimits(lookupCtx, storage.BudgetWindowFilter{OrgID: orgID})
	})
}

// GetOrCreateCachedEndUser resolves an EndUser by (orgID, externalID) using a short-TTL L1 cache + singleflight.
func (e *RBACEngine) GetOrCreateCachedEndUser(ctx context.Context, orgID, externalID string) (*domain.EndUser, error) {
	if e == nil || e.repo == nil || orgID == "" || strings.TrimSpace(externalID) == "" {
		return nil, nil
	}
	euRepo, ok := e.repo.(storage.EndUserRepository)
	if !ok || euRepo == nil {
		return nil, nil
	}
	externalID = strings.TrimSpace(externalID)
	cacheKey := orgID + "\x00" + externalID
	now := time.Now().UTC()
	if entry, hit := e.getEndUserCache(cacheKey, now); hit {
		return entry, nil
	}
	v, err, _ := e.cacheFlight.Do("eu:"+cacheKey, func() (any, error) {
		eu, err := euRepo.GetOrCreateEndUser(ctx, orgID, externalID)
		if err != nil {
			return nil, err
		}
		if eu != nil {
			e.setEndUserCache(cacheKey, eu, time.Now().UTC().Add(e.cacheTTL))
		}
		return eu, nil
	})
	if err != nil {
		return nil, err
	}
	eu, _ := v.(*domain.EndUser)
	return eu, nil
}

// InvalidateEndUser evicts a single cached EndUser entry and broadcasts Pub/Sub eviction.
func (e *RBACEngine) InvalidateEndUser(ctx context.Context, orgID, externalID string) {
	if e == nil || orgID == "" || externalID == "" {
		return
	}
	e.deleteEndUserCache(orgID + "\x00" + strings.TrimSpace(externalID))
	if e.redis != nil {
		e.redis.PublishInvalidation(ctx, storage.InvalidationEvent{
			Type:     "rbac_enduser",
			OrgID:    orgID,
			EntityID: strings.TrimSpace(externalID),
		})
	}
}

// ModelAccessGroupEvaluation summarizes active ModelAccessGroup matches for an identity and model.
type ModelAccessGroupEvaluation struct {
	MatchingGroups    []*domain.ModelAccessGroup
	GatedByGroup      bool
	MatchedGatedGroup bool
	GrantedForKey     bool
	GrantedForTeam    bool
	GrantedForProject bool
	GrantedForMember  bool
	GrantedForAny     bool
}

// EvaluateModelAccessGroupsWithCache evaluates active org-scoped ModelAccessGroups using RBACEngine's L1/L2 cache.
func (e *RBACEngine) EvaluateModelAccessGroupsWithCache(
	ctx context.Context,
	idCtx *domain.IdentityContext,
	requestedModel string,
	accessGroups []string,
) (ModelAccessGroupEvaluation, error) {
	var eval ModelAccessGroupEvaluation
	ctx = normalizeAuthzContext(ctx)
	if err := ctx.Err(); err != nil {
		return eval, err
	}
	if e == nil || e.repo == nil || idCtx == nil || idCtx.OrgID == "" || strings.TrimSpace(requestedModel) == "" {
		return eval, nil
	}
	groups, err := e.GetCachedModelAccessGroups(ctx, idCtx.OrgID)
	if err != nil {
		return eval, err
	}
	if len(groups) == 0 {
		return eval, nil
	}
	var members []*domain.ModelAccessGroupMember
	allHydrated := true
	for _, g := range groups {
		if g == nil {
			continue
		}
		if g.Members == nil {
			allHydrated = false
			break
		}
		members = append(members, g.Members...)
	}
	if !allHydrated {
		if magRepo, ok := e.repo.(storage.ModelAccessGroupRepository); ok && magRepo != nil {
			mList, mErr := magRepo.ListModelAccessGroupMembersByOrg(ctx, idCtx.OrgID)
			if mErr != nil {
				return eval, mErr
			}
			members = mList
		}
	}
	return evaluateModelAccessGroupsFromData(idCtx, requestedModel, accessGroups, groups, members), nil
}

// ModelAccessGroupReader is the narrow storage contract required to evaluate org model access groups.
type ModelAccessGroupReader interface {
	ListModelAccessGroups(ctx context.Context, filter storage.ModelAccessGroupFilter) ([]*domain.ModelAccessGroup, error)
	ListModelAccessGroupMembersByOrg(ctx context.Context, orgID string) ([]*domain.ModelAccessGroupMember, error)
}

// EvaluateModelAccessGroups evaluates active org-scoped ModelAccessGroups and their members
// against an authenticated IdentityContext and requested model.
func EvaluateModelAccessGroups(
	ctx context.Context,
	magRepo ModelAccessGroupReader,
	idCtx *domain.IdentityContext,
	requestedModel string,
	accessGroups []string,
) (ModelAccessGroupEvaluation, error) {
	var eval ModelAccessGroupEvaluation
	if magRepo == nil || idCtx == nil || idCtx.OrgID == "" || strings.TrimSpace(requestedModel) == "" {
		return eval, nil
	}
	groups, err := magRepo.ListModelAccessGroups(ctx, storage.ModelAccessGroupFilter{
		OrgID:      idCtx.OrgID,
		ActiveOnly: true,
	})
	if err != nil {
		return eval, err
	}
	if len(groups) == 0 {
		return eval, nil
	}
	members, err := magRepo.ListModelAccessGroupMembersByOrg(ctx, idCtx.OrgID)
	if err != nil {
		return eval, err
	}
	return evaluateModelAccessGroupsFromData(idCtx, requestedModel, accessGroups, groups, members), nil
}

type groupPrincipalMatches struct {
	key     bool
	team    bool
	user    bool
	project bool
	org     bool
}

func (m groupPrincipalMatches) any() bool {
	return m.key || m.team || m.user || m.project || m.org
}

type groupIdentityRefs struct {
	key    bool
	team   bool
	proj   bool
	member bool
	dyn    bool
}

func (r groupIdentityRefs) any() bool {
	return r.key || r.team || r.proj || r.member || r.dyn
}

func evaluateModelAccessGroupsFromData(
	idCtx *domain.IdentityContext,
	requestedModel string,
	accessGroups []string,
	groups []*domain.ModelAccessGroup,
	members []*domain.ModelAccessGroupMember,
) ModelAccessGroupEvaluation {
	var eval ModelAccessGroupEvaluation
	modelMembersByGroup, principalMembersByGroup := partitionModelAccessGroupMembers(idCtx.OrgID, members)
	allowDynamic := idCtx.DelegatedUserID == "" && idCtx.DelegatedTeamID == ""

	for _, g := range groups {
		if g == nil || !g.IsActive || g.OrgID != idCtx.OrgID {
			continue
		}
		if !matchesModelAllowlist(modelMembersByGroup[g.ID], requestedModel) {
			continue
		}
		principals := principalMembersByGroup[g.ID]
		ruleGroupMatch := allowDynamic && hasModelAccessGroupRef(accessGroups, g)
		refs := collectGroupIdentityRefs(idCtx, g, allowDynamic)
		if len(principals) > 0 {
			pm := matchGroupPrincipals(idCtx, principals)
			applyGatedGroupEvaluation(&eval, idCtx, g, pm, refs, ruleGroupMatch)
			continue
		}
		applyUngatedGroupEvaluation(&eval, idCtx, g, refs, ruleGroupMatch)
	}
	return eval
}

func partitionModelAccessGroupMembers(orgID string, members []*domain.ModelAccessGroupMember) (map[string][]string, map[string][]*domain.ModelAccessGroupMember) {
	modelMembersByGroup := make(map[string][]string)
	principalMembersByGroup := make(map[string][]*domain.ModelAccessGroupMember)
	for _, m := range members {
		if m == nil || m.OrgID != orgID || m.GroupID == "" {
			continue
		}
		if m.MemberType == domain.ModelAccessGroupMemberModel {
			modelMembersByGroup[m.GroupID] = append(modelMembersByGroup[m.GroupID], m.MemberID)
			continue
		}
		principalMembersByGroup[m.GroupID] = append(principalMembersByGroup[m.GroupID], m)
	}
	return modelMembersByGroup, principalMembersByGroup
}

func matchGroupPrincipals(idCtx *domain.IdentityContext, principals []*domain.ModelAccessGroupMember) groupPrincipalMatches {
	var pm groupPrincipalMatches
	for _, m := range principals {
		applyPrincipalMemberMatch(&pm, idCtx, m)
	}
	return pm
}

func applyPrincipalMemberMatch(pm *groupPrincipalMatches, idCtx *domain.IdentityContext, m *domain.ModelAccessGroupMember) {
	switch m.MemberType {
	case domain.ModelAccessGroupMemberKey:
		if idCtx.VirtualKeyID != "" && m.MemberID == idCtx.VirtualKeyID {
			pm.key = true
		}
	case domain.ModelAccessGroupMemberTeam:
		if idCtx.TeamID != "" && idCtx.DelegatedTeamID == "" && m.MemberID == idCtx.TeamID {
			pm.team = true
		}
	case domain.ModelAccessGroupMemberUser:
		if idCtx.UserID != "" && idCtx.DelegatedUserID == "" && m.MemberID == idCtx.UserID {
			pm.user = true
		}
	case domain.ModelAccessGroupMemberProject:
		if idCtx.ProjectID != "" && m.MemberID == idCtx.ProjectID {
			pm.project = true
		}
	case domain.ModelAccessGroupMemberOrg:
		if idCtx.OrgID != "" && m.MemberID == idCtx.OrgID {
			pm.org = true
		}
	}
}

func collectGroupIdentityRefs(idCtx *domain.IdentityContext, g *domain.ModelAccessGroup, allowDynamic bool) groupIdentityRefs {
	return groupIdentityRefs{
		key:    hasModelAccessGroupRef(idCtx.KeyAllowedModels, g),
		team:   hasModelAccessGroupRef(idCtx.TeamAllowedModels, g),
		proj:   hasModelAccessGroupRef(idCtx.ProjectAllowedModels, g),
		member: hasModelAccessGroupRef(idCtx.TeamMemberAllowedModels, g),
		dyn:    allowDynamic && hasModelAccessGroupRef(idCtx.DynamicAllowedModels, g),
	}
}

func applyGatedGroupEvaluation(
	eval *ModelAccessGroupEvaluation,
	idCtx *domain.IdentityContext,
	g *domain.ModelAccessGroup,
	pm groupPrincipalMatches,
	refs groupIdentityRefs,
	ruleGroupMatch bool,
) {
	eval.GatedByGroup = true
	if !pm.any() && !ruleGroupMatch {
		return
	}
	eval.MatchedGatedGroup = true
	eval.MatchingGroups = append(eval.MatchingGroups, g)
	eval.GrantedForAny = true
	eval.GrantedForKey = eval.GrantedForKey || pm.key || refs.key || ruleGroupMatch || len(idCtx.KeyAllowedModels) == 0
	eval.GrantedForTeam = eval.GrantedForTeam || pm.team || refs.team || ruleGroupMatch || len(idCtx.TeamAllowedModels) == 0
	eval.GrantedForProject = eval.GrantedForProject || pm.project || refs.proj || len(idCtx.ProjectAllowedModels) == 0
	eval.GrantedForMember = eval.GrantedForMember || pm.user || refs.member || len(idCtx.TeamMemberAllowedModels) == 0
}

func applyUngatedGroupEvaluation(
	eval *ModelAccessGroupEvaluation,
	idCtx *domain.IdentityContext,
	g *domain.ModelAccessGroup,
	refs groupIdentityRefs,
	ruleGroupMatch bool,
) {
	eval.MatchingGroups = append(eval.MatchingGroups, g)
	if !refs.any() && !ruleGroupMatch {
		return
	}
	eval.GrantedForAny = true
	eval.GrantedForKey = eval.GrantedForKey || refs.key || ruleGroupMatch || len(idCtx.KeyAllowedModels) == 0
	eval.GrantedForTeam = eval.GrantedForTeam || refs.team || ruleGroupMatch || len(idCtx.TeamAllowedModels) == 0
	eval.GrantedForProject = eval.GrantedForProject || refs.proj || len(idCtx.ProjectAllowedModels) == 0
	eval.GrantedForMember = eval.GrantedForMember || refs.member || len(idCtx.TeamMemberAllowedModels) == 0
}

func hasModelAccessGroupRef(list []string, g *domain.ModelAccessGroup) bool {
	if g == nil || len(list) == 0 {
		return false
	}
	return slices.Contains(list, g.Name) || slices.Contains(list, g.ID)
}
