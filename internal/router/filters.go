package router

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/auth"
	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/health"
)

// RoutingContext carries per-request routing metadata and the mutable candidate slice
// passed through registered RoutingPlugins.
type RoutingContext struct {
	OrgID           string
	GroupAlias      string
	Request         *domain.CanonicalChatRequest
	Candidates      []*domain.Deployment
	EstimatedTokens int
}

// RoutingPlugin filters or reorders candidate deployments during Stage 2 filtering.
type RoutingPlugin interface {
	Name() string
	Filter(ctx context.Context, rc *RoutingContext) ([]*domain.Deployment, error)
}

// RoutingPluginFunc adapts a plain function into a RoutingPlugin.
type RoutingPluginFunc struct {
	PluginName string
	Fn         func(ctx context.Context, rc *RoutingContext) ([]*domain.Deployment, error)
}

// Name returns the configured plugin identifier.
func (f RoutingPluginFunc) Name() string {
	return f.PluginName
}

// Filter executes Fn against rc, or returns rc.Candidates unchanged when Fn is nil.
func (f RoutingPluginFunc) Filter(ctx context.Context, rc *RoutingContext) ([]*domain.Deployment, error) {
	if f.Fn == nil {
		if rc == nil {
			return nil, nil
		}
		return rc.Candidates, nil
	}
	return f.Fn(ctx, rc)
}

// BudgetCheckFn reports whether a deployment is within its configured spend budget
// for orgID. Returning false excludes the deployment from selection.
type BudgetCheckFn func(ctx context.Context, orgID string, dep *domain.Deployment) bool

// ContextWindowExhaustedError is returned when every otherwise-eligible deployment
// is pruned solely because EstimatedTokens exceeds GlobalModel.MaxInputTokens.
// It wraps a 400 context_length_exceeded *domain.GatewayError so callers can either
// trigger context-window fallbacks or surface the standard API error.
type ContextWindowExhaustedError struct {
	EstimatedTokens int
	MaxInputTokens  int
	GatewayErr      *domain.GatewayError
}

func newContextWindowExhaustedError(estTokens, maxTokens int) *ContextWindowExhaustedError {
	msg := fmt.Sprintf("Estimated input tokens (%d) exceed the maximum context window across all available deployments", estTokens)
	if maxTokens > 0 {
		msg = fmt.Sprintf("Estimated input tokens (%d) exceed maximum context window (%d tokens) across all available deployments", estTokens, maxTokens)
	}
	return &ContextWindowExhaustedError{
		EstimatedTokens: estTokens,
		MaxInputTokens:  maxTokens,
		GatewayErr: &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "context_length_exceeded",
			Message:    msg,
		},
	}
}

// Error returns the underlying GatewayError message.
func (e *ContextWindowExhaustedError) Error() string {
	if e == nil {
		return ""
	}
	if e.GatewayErr != nil {
		return e.GatewayErr.Error()
	}
	return fmt.Sprintf("[400:context_length_exceeded] estimated tokens %d exceed context window", e.EstimatedTokens)
}

// Unwrap exposes the underlying *domain.GatewayError for errors.As matching.
func (e *ContextWindowExhaustedError) Unwrap() error {
	if e == nil || e.GatewayErr == nil {
		return nil
	}
	return e.GatewayErr
}

// DeploymentAccessPolicy encodes tenant-scoped deployment ID and mandatory routing-tag allowlists
// enforced inside FilterPipeline regardless of whether the caller supplied routing tag hints.
type DeploymentAccessPolicy struct {
	KeyAllowedDeployments     []string
	ProjectAllowedDeployments []string
	TeamAllowedDeployments    []string
	KeyAllowedRoutingTags     []string
	ProjectAllowedRoutingTags []string
	TeamAllowedRoutingTags    []string
}

// HasConstraints reports whether any deployment ID or routing-tag restriction is active.
func (p *DeploymentAccessPolicy) HasConstraints() bool {
	if p == nil {
		return false
	}
	return len(p.KeyAllowedDeployments) > 0 ||
		len(p.ProjectAllowedDeployments) > 0 ||
		len(p.TeamAllowedDeployments) > 0 ||
		len(p.KeyAllowedRoutingTags) > 0 ||
		len(p.ProjectAllowedRoutingTags) > 0 ||
		len(p.TeamAllowedRoutingTags) > 0
}

type deploymentAccessPolicyCtxKey struct{}

// WithDeploymentAccessPolicy attaches an explicit DeploymentAccessPolicy to ctx.
func WithDeploymentAccessPolicy(ctx context.Context, policy *DeploymentAccessPolicy) context.Context {
	if ctx == nil || policy == nil {
		return ctx
	}
	return context.WithValue(ctx, deploymentAccessPolicyCtxKey{}, policy)
}

// DeploymentAccessPolicyFromContext resolves an explicit DeploymentAccessPolicy from ctx,
// falling back to auth.IdentityFromContext(ctx) so every authenticated inference path
// enforces deployment and routing-tag policies unconditionally.
func DeploymentAccessPolicyFromContext(ctx context.Context) *DeploymentAccessPolicy {
	if ctx == nil {
		return nil
	}
	if p, ok := ctx.Value(deploymentAccessPolicyCtxKey{}).(*DeploymentAccessPolicy); ok && p != nil {
		return p
	}
	idCtx := auth.IdentityFromContext(ctx)
	if idCtx == nil {
		return nil
	}
	p := &DeploymentAccessPolicy{
		KeyAllowedDeployments:     idCtx.KeyAllowedDeployments,
		ProjectAllowedDeployments: idCtx.ProjectAllowedDeployments,
		TeamAllowedDeployments:    idCtx.TeamAllowedDeployments,
		KeyAllowedRoutingTags:     idCtx.KeyAllowedRoutingTags,
		ProjectAllowedRoutingTags: idCtx.ProjectAllowedRoutingTags,
		TeamAllowedRoutingTags:    idCtx.TeamAllowedRoutingTags,
	}
	if !p.HasConstraints() {
		return nil
	}
	return p
}

// DeploymentRestrictedError is returned when every otherwise-eligible deployment
// is excluded solely by tenant DeploymentAccessPolicy (allowed_deployments or allowed_routing_tags).
type DeploymentRestrictedError struct {
	Reason     string
	GatewayErr *domain.GatewayError
}

func newDeploymentRestrictedError(reason string) *DeploymentRestrictedError {
	msg := "No eligible deployments match the caller's deployment access policy"
	if strings.TrimSpace(reason) != "" {
		msg = reason
	}
	return &DeploymentRestrictedError{
		Reason: msg,
		GatewayErr: &domain.GatewayError{
			StatusCode: http.StatusForbidden,
			Type:       domain.ErrorTypePermission,
			Code:       "deployment_restricted",
			Message:    msg,
		},
	}
}

// Error returns the underlying GatewayError message.
func (e *DeploymentRestrictedError) Error() string {
	if e == nil {
		return ""
	}
	if e.GatewayErr != nil {
		return e.GatewayErr.Error()
	}
	return e.Reason
}

// Unwrap exposes the underlying *domain.GatewayError for errors.As matching.
func (e *DeploymentRestrictedError) Unwrap() error {
	if e == nil || e.GatewayErr == nil {
		return nil
	}
	return e.GatewayErr
}

// OrgPolicyDeniedError is returned when every active, non-excluded deployment
// in a model group is denied solely by organization provider subscription or
// model policy (`AuthorizeDeployment`), preserving the underlying 403 error
// instead of masking it as 503 all_deployments_unavailable.
type OrgPolicyDeniedError struct {
	GatewayErr *domain.GatewayError
}

func newOrgPolicyDeniedError(err error) *OrgPolicyDeniedError {
	var gwErr *domain.GatewayError
	if errors.As(err, &gwErr) && gwErr != nil {
		cp := *gwErr
		return &OrgPolicyDeniedError{GatewayErr: &cp}
	}
	return &OrgPolicyDeniedError{
		GatewayErr: &domain.GatewayError{
			StatusCode: http.StatusForbidden,
			Type:       domain.ErrorTypePermission,
			Code:       "org_policy_denied",
			Message:    "Requested model deployment is denied by organization policy",
		},
	}
}

// Error returns the underlying GatewayError message.
func (e *OrgPolicyDeniedError) Error() string {
	if e == nil || e.GatewayErr == nil {
		return "organization policy denied"
	}
	return e.GatewayErr.Error()
}

// Unwrap exposes the underlying *domain.GatewayError for errors.As matching.
func (e *OrgPolicyDeniedError) Unwrap() error {
	if e == nil || e.GatewayErr == nil {
		return nil
	}
	return e.GatewayErr
}

// FilterPipeline applies ordered deployment eligibility checks and registered
// RoutingPlugins before load-balancer selection. Configuration methods should be
// called during initialization before concurrent FilterEligibleDeployments calls.
type FilterPipeline struct {
	healthMon       *health.Monitor
	lb              *LoadBalancer
	cfg             config.RouterConfig
	budgetCheck     BudgetCheckFn
	priorityLimiter *DynamicPriorityLimiter
	slotLimiter     *DeploymentSlotLimiter
	tagMatchAll     bool
	plugins         []RoutingPlugin
	now             func() time.Time
}

// NewFilterPipeline constructs a FilterPipeline with optional initial RoutingPlugins.
func NewFilterPipeline(healthMon *health.Monitor, lb *LoadBalancer, cfg config.RouterConfig, plugins ...RoutingPlugin) *FilterPipeline {
	var copied []RoutingPlugin
	for _, plugin := range plugins {
		if plugin != nil {
			copied = append(copied, plugin)
		}
	}
	return &FilterPipeline{
		healthMon: healthMon,
		lb:        lb,
		cfg:       cfg,
		plugins:   copied,
		now:       time.Now,
	}
}

// SetBudgetCheck configures an optional deployment/provider budget gate callback.
func (p *FilterPipeline) SetBudgetCheck(fn BudgetCheckFn) {
	if p != nil {
		p.budgetCheck = fn
	}
}

// SetPriorityLimiter configures an optional DynamicPriorityLimiter for PTU reservation filtering.
func (p *FilterPipeline) SetPriorityLimiter(l *DynamicPriorityLimiter) {
	if p != nil {
		p.priorityLimiter = l
	}
}

// SetSlotLimiter configures an optional DeploymentSlotLimiter for MaxParallelRequests filtering.
func (p *FilterPipeline) SetSlotLimiter(l *DeploymentSlotLimiter) {
	if p != nil {
		p.slotLimiter = l
	}
}

// SetTagMatchAll controls whether plain tags in GoRouteExtensions.Tags require
// all tags (true) or any tag (false, default).
func (p *FilterPipeline) SetTagMatchAll(matchAll bool) {
	if p != nil {
		p.tagMatchAll = matchAll
	}
}

// AddPlugin appends a non-nil RoutingPlugin to the end of the pipeline.
func (p *FilterPipeline) AddPlugin(plugin RoutingPlugin) {
	if p != nil && plugin != nil {
		p.plugins = append(p.plugins, plugin)
	}
}

// FilterContext runs FilterEligibleDeployments using the fields of rc.
func (p *FilterPipeline) FilterContext(ctx context.Context, rc *RoutingContext) ([]*domain.Deployment, error) {
	if rc == nil {
		return nil, nil
	}
	return p.FilterEligibleDeployments(ctx, rc.OrgID, rc.GroupAlias, rc.Request, rc.Candidates, rc.EstimatedTokens)
}

// FilterEligibleDeployments evaluates deployments through ordered filter stages:
//  1. Active deployment status, non-nil GlobalModel, and active/non-expired Credential
//  2. Active background health with staleness threshold (retaining all if all unhealthy)
//  3. Chat capabilities and context-window capacity (returning *ContextWindowExhaustedError if all fail context window alone)
//  4. Region affinity from GoRouteExtensions.AllowedRegion
//  5. Tag matching from GoRouteExtensions.Tags
//  6. Live RPM/TPM saturation gate via LoadBalancer signals (with non-strict safety fallback)
//  7. Optional budget gate callback
//  8. Registered RoutingPlugins in order
//
// When optional filters are inactive and all candidates pass, candidates is returned
// without heap allocations.
func (p *FilterPipeline) FilterEligibleDeployments(
	ctx context.Context,
	orgID string,
	groupAlias string,
	req *domain.CanonicalChatRequest,
	candidates []*domain.Deployment,
	estimatedTokens int,
) ([]*domain.Deployment, error) {
	return p.FilterEligibleDeploymentsWithSignals(ctx, orgID, groupAlias, req, candidates, estimatedTokens, nil)
}

// FilterEligibleDeploymentsWithSignals runs all eligibility filter stages while reusing
// an optional pre-fetched SignalSnapshot so Stage 6 does not issue a second Redis HGetAll pipeline.
func (p *FilterPipeline) FilterEligibleDeploymentsWithSignals(
	ctx context.Context,
	orgID string,
	groupAlias string,
	req *domain.CanonicalChatRequest,
	candidates []*domain.Deployment,
	estimatedTokens int,
	snap *SignalSnapshot,
) ([]*domain.Deployment, error) {
	eligible, _, err := p.FilterEligibleDeploymentsDetailed(ctx, orgID, groupAlias, req, candidates, estimatedTokens, snap)
	return eligible, err
}

// FilterEligibleDeploymentsDetailed runs all eligibility filter stages while reusing
// an optional pre-fetched SignalSnapshot and reports whether Stage 6 capacity/concurrency/PTU
// saturation emptied the candidate set.
func (p *FilterPipeline) FilterEligibleDeploymentsDetailed(
	ctx context.Context,
	orgID string,
	groupAlias string,
	req *domain.CanonicalChatRequest,
	candidates []*domain.Deployment,
	estimatedTokens int,
	snap *SignalSnapshot,
) ([]*domain.Deployment, bool, error) {
	return p.FilterEligibleDeploymentsForGroup(ctx, orgID, groupAlias, false, req, candidates, estimatedTokens, snap)
}

// FilterEligibleDeploymentsForGroup runs all eligibility filter stages while honoring
// group/request DropUnsupportedParams preference (preferring fully capable deployments before
// falling back to partial-capability deployments).
func (p *FilterPipeline) FilterEligibleDeploymentsForGroup(
	ctx context.Context,
	orgID string,
	groupAlias string,
	groupDropParams bool,
	req *domain.CanonicalChatRequest,
	candidates []*domain.Deployment,
	estimatedTokens int,
	snap *SignalSnapshot,
) ([]*domain.Deployment, bool, error) {
	if len(candidates) == 0 {
		return nil, false, nil
	}
	if estimatedTokens < 0 {
		estimatedTokens = 0
	}

	opts := p.snapshotFilterOptions()
	depPolicy := DeploymentAccessPolicyFromContext(ctx)

	candidates = filterStage1Base(candidates, opts.nowFn)
	if len(candidates) == 0 {
		return nil, false, nil
	}
	candidates, err := filterStage1bDeploymentAllowlist(candidates, depPolicy)
	if err != nil || len(candidates) == 0 {
		return nil, false, err
	}
	candidates = filterStage2Health(candidates, opts.healthMon, opts.cfg.HealthStalenessThreshold)

	candidates, err = filterStage3CapabilitiesAndContext(candidates, opts.cfg, groupDropParams, req, estimatedTokens)
	if err != nil || len(candidates) == 0 {
		return nil, false, err
	}
	candidates, err = filterStage4And5RegionAndTags(candidates, req, depPolicy, opts.tagMatchAll)
	if err != nil || len(candidates) == 0 {
		return nil, false, err
	}

	candidates, sat := filterStage6CapacityAndPTU(ctx, opts, req, candidates, estimatedTokens, snap)
	if len(candidates) == 0 {
		return nil, sat, nil
	}
	if opts.budgetCheck != nil {
		candidates = filterDeploymentsLazy(candidates, func(d *domain.Deployment) bool {
			return opts.budgetCheck(ctx, orgID, d)
		})
		if len(candidates) == 0 {
			return nil, false, nil
		}
	}
	return filterStage8Plugins(ctx, opts.plugins, orgID, groupAlias, req, candidates, estimatedTokens)
}

type filterStageOptions struct {
	healthMon       *health.Monitor
	lb              *LoadBalancer
	cfg             config.RouterConfig
	budgetCheck     BudgetCheckFn
	priorityLimiter *DynamicPriorityLimiter
	slotLimiter     *DeploymentSlotLimiter
	tagMatchAll     bool
	plugins         []RoutingPlugin
	nowFn           func() time.Time
}

func (p *FilterPipeline) snapshotFilterOptions() filterStageOptions {
	opts := filterStageOptions{nowFn: time.Now}
	if p == nil {
		return opts
	}
	opts.healthMon = p.healthMon
	opts.lb = p.lb
	opts.cfg = p.cfg
	opts.budgetCheck = p.budgetCheck
	opts.priorityLimiter = p.priorityLimiter
	opts.slotLimiter = p.slotLimiter
	opts.tagMatchAll = p.tagMatchAll
	opts.plugins = p.plugins
	if p.now != nil {
		opts.nowFn = p.now
	}
	return opts
}

func filterDeploymentsLazy(candidates []*domain.Deployment, keep func(*domain.Deployment) bool) []*domain.Deployment {
	var filtered []*domain.Deployment
	for i, d := range candidates {
		if keep(d) {
			if filtered != nil {
				filtered = append(filtered, d)
			}
			continue
		}
		if filtered == nil {
			filtered = make([]*domain.Deployment, i, len(candidates)-1)
			copy(filtered, candidates[:i])
		}
	}
	if filtered != nil {
		return filtered
	}
	return candidates
}

func filterStage1Base(candidates []*domain.Deployment, nowFn func() time.Time) []*domain.Deployment {
	var nowUTC time.Time
	for _, d := range candidates {
		if d != nil && d.Credential != nil && d.Credential.ExpiresAt != nil {
			nowUTC = nowFn().UTC()
			break
		}
	}
	return filterDeploymentsLazy(candidates, func(d *domain.Deployment) bool {
		return isBaseEligibleDeployment(d, nowUTC)
	})
}

func filterStage1bDeploymentAllowlist(candidates []*domain.Deployment, depPolicy *DeploymentAccessPolicy) ([]*domain.Deployment, error) {
	if depPolicy == nil || (len(depPolicy.KeyAllowedDeployments) == 0 && len(depPolicy.ProjectAllowedDeployments) == 0 && len(depPolicy.TeamAllowedDeployments) == 0) {
		return candidates, nil
	}
	candidates = filterDeploymentsLazy(candidates, func(d *domain.Deployment) bool {
		return deploymentMatchesAllowlists(d.ID, depPolicy.KeyAllowedDeployments, depPolicy.ProjectAllowedDeployments, depPolicy.TeamAllowedDeployments)
	})
	if len(candidates) == 0 {
		return nil, newDeploymentRestrictedError("No active deployments match allowed_deployments policy")
	}
	return candidates, nil
}

func filterStage2Health(candidates []*domain.Deployment, healthMon *health.Monitor, staleness time.Duration) []*domain.Deployment {
	if healthMon == nil {
		return candidates
	}
	healthy := filterDeploymentsLazy(candidates, func(d *domain.Deployment) bool {
		return healthMon.IsHealthyWithMaxAge(d.ID, staleness)
	})
	if len(healthy) > 0 {
		return healthy
	}
	return candidates
}

type stage3EvalResult struct {
	stage3        []*domain.Deployment
	stage3Partial []*domain.Deployment
	capEligible   int
	ctxPruned     int
	maxSeenWindow int
}

func filterStage3CapabilitiesAndContext(
	candidates []*domain.Deployment,
	cfg config.RouterConfig,
	groupDropParams bool,
	req *domain.CanonicalChatRequest,
	estimatedTokens int,
) ([]*domain.Deployment, error) {
	needsStream, needsTools, needsVision, needsJSONSchema, needsReasoning := extractChatCapabilityNeeds(req)
	checkCaps := needsStream || needsTools || needsVision || needsJSONSchema || needsReasoning
	if !checkCaps && estimatedTokens <= 0 {
		return candidates, nil
	}

	dropEnabled := resolveEffectiveDropUnsupported(cfg.DropUnsupportedParams, groupDropParams, req)
	eval := evaluateStage3Candidates(candidates, checkCaps, needsStream, needsTools, needsVision, needsJSONSchema, needsReasoning, dropEnabled, estimatedTokens)
	return finalizeStage3Candidates(candidates, eval, dropEnabled, estimatedTokens)
}

func resolveEffectiveDropUnsupported(cfgDrop, groupDrop bool, req *domain.CanonicalChatRequest) bool {
	if req != nil && req.GoRouteExtensions != nil && req.GoRouteExtensions.DropUnsupportedParams != nil {
		return *req.GoRouteExtensions.DropUnsupportedParams
	}
	return cfgDrop || groupDrop
}

func evaluateStage3Candidates(
	candidates []*domain.Deployment,
	checkCaps, needsStream, needsTools, needsVision, needsJSONSchema, needsReasoning, dropEnabled bool,
	estimatedTokens int,
) stage3EvalResult {
	var eval stage3EvalResult
	for i, d := range candidates {
		gm := d.GlobalModel
		nonDropCapOK := modelSupportsChatRequirements(gm, needsStream, false, needsVision, false, false)
		fullCapOK := !checkCaps || (nonDropCapOK && modelSupportsChatRequirements(gm, false, needsTools, false, needsJSONSchema, needsReasoning))
		if fullCapOK || (dropEnabled && nonDropCapOK) {
			eval.capEligible++
		}
		ctxOK := estimatedTokens == 0 || gm.MaxInputTokens <= 0 || estimatedTokens <= gm.MaxInputTokens
		if !ctxOK {
			eval.ctxPruned++
			eval.maxSeenWindow = max(eval.maxSeenWindow, gm.MaxInputTokens)
		}
		if fullCapOK && ctxOK {
			if eval.stage3 != nil {
				eval.stage3 = append(eval.stage3, d)
			}
			continue
		}
		if dropEnabled && nonDropCapOK && ctxOK {
			eval.stage3Partial = append(eval.stage3Partial, d)
		}
		if eval.stage3 == nil {
			eval.stage3 = make([]*domain.Deployment, i, len(candidates)-1)
			copy(eval.stage3, candidates[:i])
		}
	}
	return eval
}

func finalizeStage3Candidates(candidates []*domain.Deployment, eval stage3EvalResult, dropEnabled bool, estimatedTokens int) ([]*domain.Deployment, error) {
	if eval.stage3 == nil {
		return candidates, nil
	}
	if len(eval.stage3) > 0 {
		return eval.stage3, nil
	}
	if dropEnabled && len(eval.stage3Partial) > 0 {
		return eval.stage3Partial, nil
	}
	if eval.capEligible == len(candidates) && eval.ctxPruned == len(candidates) {
		return nil, newContextWindowExhaustedError(estimatedTokens, eval.maxSeenWindow)
	}
	return nil, nil
}

func filterStage4And5RegionAndTags(
	candidates []*domain.Deployment,
	req *domain.CanonicalChatRequest,
	depPolicy *DeploymentAccessPolicy,
	tagMatchAll bool,
) ([]*domain.Deployment, error) {
	var allowedRegion string
	var reqTags []string
	if req != nil && req.GoRouteExtensions != nil {
		allowedRegion = strings.TrimSpace(req.GoRouteExtensions.AllowedRegion)
		reqTags = req.GoRouteExtensions.Tags
	}
	if allowedRegion != "" {
		candidates = filterDeploymentsLazy(candidates, func(d *domain.Deployment) bool {
			return strings.EqualFold(strings.TrimSpace(d.Region), allowedRegion)
		})
		if len(candidates) == 0 {
			return nil, nil
		}
	}
	if len(reqTags) > 0 && shouldEnforceTagFilter(candidates, reqTags) {
		candidates = filterDeploymentsLazy(candidates, func(d *domain.Deployment) bool {
			return matchDeploymentTags(d.Tags, reqTags, tagMatchAll)
		})
		if len(candidates) == 0 {
			return nil, nil
		}
	}
	if depPolicy != nil && (len(depPolicy.KeyAllowedRoutingTags) > 0 || len(depPolicy.ProjectAllowedRoutingTags) > 0 || len(depPolicy.TeamAllowedRoutingTags) > 0) {
		candidates = filterDeploymentsLazy(candidates, func(d *domain.Deployment) bool {
			return deploymentSatisfiesRoutingTagPolicy(d.Tags, depPolicy)
		})
		if len(candidates) == 0 {
			return nil, newDeploymentRestrictedError("No eligible deployments satisfy allowed_routing_tags policy")
		}
	}
	return candidates, nil
}

func filterStage6CapacityAndPTU(
	ctx context.Context,
	opts filterStageOptions,
	req *domain.CanonicalChatRequest,
	candidates []*domain.Deployment,
	estimatedTokens int,
	snap *SignalSnapshot,
) ([]*domain.Deployment, bool) {
	if (opts.lb != nil && hasCapacityLimits(candidates)) || (opts.slotLimiter != nil && hasParallelLimits(candidates)) {
		var estOut int
		if req != nil && req.MaxTokens != nil && *req.MaxTokens > 0 {
			estOut = *req.MaxTokens
		}
		var slotCounts map[string]int
		if opts.slotLimiter != nil {
			slotCounts = opts.slotLimiter.ActiveCounts(ctx, candidates)
		}
		var sat bool
		candidates, sat = filterByCapacityWithSlots(opts.lb, candidates, estimatedTokens, estOut, opts.cfg.StrictCapacityFiltering, snap, slotCounts, opts.nowFn())
		if len(candidates) == 0 {
			return nil, sat
		}
	}
	if opts.priorityLimiter != nil && opts.priorityLimiter.getPTURepo() != nil {
		candidates = filterByPTUReservationsWithSignals(ctx, opts.lb, opts.priorityLimiter, candidates, estimatedTokens, snap, opts.nowFn())
		if len(candidates) == 0 {
			return nil, true
		}
	}
	return candidates, false
}

func filterStage8Plugins(
	ctx context.Context,
	plugins []RoutingPlugin,
	orgID, groupAlias string,
	req *domain.CanonicalChatRequest,
	candidates []*domain.Deployment,
	estimatedTokens int,
) ([]*domain.Deployment, bool, error) {
	if len(plugins) == 0 {
		return candidates, false, nil
	}
	rc := &RoutingContext{
		OrgID:           orgID,
		GroupAlias:      groupAlias,
		Request:         req,
		Candidates:      candidates,
		EstimatedTokens: estimatedTokens,
	}
	for _, plugin := range plugins {
		if plugin == nil {
			continue
		}
		next, err := plugin.Filter(ctx, rc)
		if err != nil {
			return nil, false, err
		}
		rc.Candidates = next
		candidates = next
		if len(candidates) == 0 {
			return nil, false, nil
		}
	}
	return candidates, false, nil
}

func isBaseEligibleDeployment(d *domain.Deployment, nowUTC time.Time) bool {
	if d == nil || d.Status != domain.DeploymentStatusActive || d.GlobalModel == nil {
		return false
	}
	if d.Credential != nil {
		if !d.Credential.IsActive {
			return false
		}
		if d.Credential.ExpiresAt != nil && !nowUTC.Before(*d.Credential.ExpiresAt) {
			return false
		}
	}
	return true
}

func extractChatCapabilityNeeds(req *domain.CanonicalChatRequest) (stream, tools, vision, jsonSchema, reasoning bool) {
	if req == nil {
		return false, false, false, false, false
	}
	stream = req.Stream
	tools = len(req.Tools) > 0
	jsonSchema = req.ResponseFormat != nil && strings.EqualFold(strings.TrimSpace(req.ResponseFormat.Type), "json_schema")
	reasoning = domain.HasActiveReasoningEffort(req.ReasoningEffort)
	for i := range req.Messages {
		parts := req.Messages[i].Parts
		for j := range parts {
			p := &parts[j]
			if ((p.Type == "image_url" || p.Type == "input_image") && (p.ImageURL == nil || p.ImageURL.URL != "")) ||
				(p.ImageURL != nil && p.ImageURL.URL != "") {
				vision = true
				return
			}
		}
	}
	return
}

func modelSupportsChatRequirements(gm *domain.GlobalModel, stream, tools, vision, jsonSchema, reasoning bool) bool {
	caps := gm.ResolveCapabilities()
	if stream && caps.Streaming == domain.CapabilityUnsupported {
		return false
	}
	if tools && caps.Tools == domain.CapabilityUnsupported {
		return false
	}
	if vision && caps.Vision == domain.CapabilityUnsupported {
		return false
	}
	if jsonSchema && caps.StructuredOutputs == domain.CapabilityUnsupported {
		return false
	}
	if reasoning && caps.Reasoning == domain.CapabilityUnsupported {
		return false
	}
	return true
}

func shouldEnforceTagFilter(candidates []*domain.Deployment, reqTags []string) bool {
	for _, d := range candidates {
		if len(d.Tags) > 0 {
			return true
		}
	}
	for _, raw := range reqTags {
		tag := strings.TrimSpace(raw)
		if tag == "*" || (len(tag) > 1 && tag[0] == '&' && strings.TrimSpace(tag[1:]) != "") {
			return true
		}
	}
	return false
}

// matchDeploymentTags evaluates deployment tags against requested tag filters.
// Supported syntax in reqTags:
//   - "eu"       plain tag (all required when matchAll is true; any when matchAll is false)
//   - "&gpu"     required tag (always required regardless of matchAll)
//   - "!legacy"  excluded tag (always rejected regardless of matchAll)
//   - "prefix*"  trailing wildcard prefix match (can combine with & or !)
func matchDeploymentTags(depTags, reqTags []string, matchAll bool) bool {
	if len(reqTags) == 0 {
		return true
	}
	hasPlain := false
	matchedPlain := false
	for _, raw := range reqTags {
		tag := strings.TrimSpace(raw)
		if tag == "" {
			continue
		}
		switch tag[0] {
		case '!':
			pat := strings.TrimSpace(tag[1:])
			if pat != "" && matchSingleTag(depTags, pat) {
				return false
			}
		case '&':
			pat := strings.TrimSpace(tag[1:])
			if pat != "" && !matchSingleTag(depTags, pat) {
				return false
			}
		default:
			hasPlain = true
			if matchAll {
				if !matchSingleTag(depTags, tag) {
					return false
				}
			} else if !matchedPlain && matchSingleTag(depTags, tag) {
				matchedPlain = true
			}
		}
	}
	if hasPlain && !matchAll && !matchedPlain {
		return false
	}
	return true
}

func matchSingleTag(depTags []string, pattern string) bool {
	if pattern == "" {
		return false
	}
	if strings.HasSuffix(pattern, "*") {
		prefix := pattern[:len(pattern)-1]
		for _, dt := range depTags {
			dt = strings.TrimSpace(dt)
			if len(dt) >= len(prefix) && strings.EqualFold(dt[:len(prefix)], prefix) {
				return true
			}
		}
		return false
	}
	for _, dt := range depTags {
		if strings.EqualFold(strings.TrimSpace(dt), pattern) {
			return true
		}
	}
	return false
}

func hasCapacityLimits(candidates []*domain.Deployment) bool {
	for _, d := range candidates {
		if d != nil && (d.RPMCapacity > 0 || d.TPMCapacity > 0 || d.ITPMCapacity > 0 || d.OTPMCapacity > 0 || d.MaxParallelRequests > 0) {
			return true
		}
	}
	return false
}

func hasParallelLimits(candidates []*domain.Deployment) bool {
	for _, d := range candidates {
		if d != nil && d.MaxParallelRequests > 0 {
			return true
		}
	}
	return false
}

func filterByCapacityWithSlots(
	lb *LoadBalancer,
	candidates []*domain.Deployment,
	estInput int,
	estOutput int,
	strict bool,
	snap *SignalSnapshot,
	slotCounts map[string]int,
	now time.Time,
) ([]*domain.Deployment, bool) {
	if !hasCapacityConstraints(candidates) {
		return candidates, false
	}
	var signals map[string]deploymentTelemetry
	if snap != nil && snap.signals != nil {
		signals = snap.signals
	} else if lb != nil && lb.redis != nil && lb.redis.Client() != nil {
		shared, err := lb.readSharedSignals(candidates)
		if err != nil {
			lb.setSharedDegraded(true, "capacity_filter")
		} else {
			lb.setSharedDegraded(false, "capacity_filter")
			signals = shared
		}
	}

	if signals == nil && lb != nil {
		lb.mu.RLock()
		defer lb.mu.RUnlock()
	}

	var filtered []*domain.Deployment
	anyParallelSat := false
	for i, d := range candidates {
		usedRPM, usedTPM, usedITPM, usedOTPM, inFlight := deploymentWindowCapacityMetrics(lb, signals, d.ID, now)
		activeSlots := inFlight
		if slotCounts != nil {
			if cnt, ok := slotCounts[d.ID]; ok {
				activeSlots = cnt
			}
		}
		if parallelSaturated(d, activeSlots) {
			anyParallelSat = true
		}
		if !isDeploymentCapacitySaturated(d, usedRPM, usedTPM, usedITPM, usedOTPM, activeSlots, estInput, estOutput) {
			if filtered != nil {
				filtered = append(filtered, d)
			}
			continue
		}
		if filtered == nil {
			filtered = make([]*domain.Deployment, i, len(candidates)-1)
			copy(filtered, candidates[:i])
		}
	}

	if filtered == nil {
		return candidates, false
	}
	if len(filtered) == 0 {
		if strict || anyParallelSat {
			return nil, true
		}
		// Non-strict safety fallback for soft RPM/TPM counters: avoid blackholing the group.
		return candidates, true
	}
	return filtered, false
}

func deploymentWindowUsage(lb *LoadBalancer, signals map[string]deploymentTelemetry, depID string, now time.Time) (int, int) {
	rpm, tpm, _, _, _ := deploymentWindowCapacityMetrics(lb, signals, depID, now)
	return rpm, tpm
}

func deploymentWindowCapacityMetrics(lb *LoadBalancer, signals map[string]deploymentTelemetry, depID string, now time.Time) (int, int, int, int, int) {
	if signals != nil {
		sig, ok := signals[depID]
		if !ok {
			return 0, 0, 0, 0, 0
		}
		if sig.windowStart.IsZero() || now.Sub(sig.windowStart) < time.Minute {
			return sig.usedRPM, sig.usedTPM, sig.usedITPM, sig.usedOTPM, sig.inFlight
		}
		return 0, 0, 0, 0, sig.inFlight
	}
	if lb == nil {
		return 0, 0, 0, 0, 0
	}
	m, ok := lb.metrics[depID]
	if !ok || m == nil {
		return 0, 0, 0, 0, 0
	}
	if m.windowStart.IsZero() || now.Sub(m.windowStart) < time.Minute {
		return m.usedRPM, m.usedTPM, m.usedITPM, m.usedOTPM, m.inFlight
	}
	return 0, 0, 0, 0, m.inFlight
}

func parallelSaturated(d *domain.Deployment, activeSlots int) bool {
	return d != nil && d.MaxParallelRequests > 0 && activeSlots >= d.MaxParallelRequests
}

func isDeploymentCapacitySaturated(d *domain.Deployment, usedRPM, usedTPM, usedITPM, usedOTPM, activeSlots, estInput, estOutput int) bool {
	if d == nil {
		return false
	}
	if parallelSaturated(d, activeSlots) {
		return true
	}
	if d.RPMCapacity > 0 && usedRPM >= d.RPMCapacity {
		return true
	}
	if d.TPMCapacity > 0 && usedTPM+estInput+estOutput > d.TPMCapacity {
		return true
	}
	if d.ITPMCapacity > 0 && usedITPM+estInput > d.ITPMCapacity {
		return true
	}
	if d.OTPMCapacity > 0 && (usedOTPM+estOutput > d.OTPMCapacity || (estOutput == 0 && usedOTPM >= d.OTPMCapacity)) {
		return true
	}
	return false
}

func filterByPTUReservationsWithSignals(
	ctx context.Context,
	lb *LoadBalancer,
	limiter *DynamicPriorityLimiter,
	candidates []*domain.Deployment,
	estTokens int,
	snap *SignalSnapshot,
	now time.Time,
) []*domain.Deployment {
	if limiter == nil || len(candidates) == 0 {
		return candidates
	}
	teamID := CallerTeamIDFromContext(ctx)
	var filtered []*domain.Deployment
	for i, d := range candidates {
		alloc, err := limiter.EvaluateDeploymentPTU(ctx, d, teamID)
		exclude := err != nil
		if err == nil && alloc.HasAnyShares && alloc.TeamShare == nil {
			if d.RPMCapacity > 0 && alloc.AvailableRPMForTeam <= 0 {
				exclude = true
			} else if d.TPMCapacity > 0 && alloc.AvailableTPMForTeam <= 0 {
				exclude = true
			} else if lb != nil && (d.RPMCapacity > 0 || d.TPMCapacity > 0) {
				var usedRPM, usedTPM int
				if snap != nil && snap.signals != nil {
					usedRPM, usedTPM = deploymentWindowUsage(lb, snap.signals, d.ID, now)
				} else {
					usedRPM, usedTPM = lb.DeploymentWindowUsage(d.ID, now)
				}
				if d.RPMCapacity > 0 && usedRPM >= alloc.AvailableRPMForTeam {
					exclude = true
				} else if d.TPMCapacity > 0 && usedTPM+estTokens > alloc.AvailableTPMForTeam {
					exclude = true
				}
			}
		}
		if !exclude {
			if filtered != nil {
				filtered = append(filtered, d)
			}
			continue
		}
		if filtered == nil {
			filtered = make([]*domain.Deployment, i, len(candidates)-1)
			copy(filtered, candidates[:i])
		}
	}
	if filtered == nil {
		return candidates
	}
	return filtered
}

func deploymentMatchesAllowlists(depID string, scopes ...[]string) bool {
	depID = strings.TrimSpace(depID)
	for _, allowlist := range scopes {
		if len(allowlist) == 0 {
			continue
		}
		matched := false
		for _, pattern := range allowlist {
			p := strings.TrimSpace(pattern)
			if p == "" {
				continue
			}
			if p == "*" || p == depID {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	return true
}

func deploymentSatisfiesRoutingTagPolicy(depTags []string, policy *DeploymentAccessPolicy) bool {
	if policy == nil {
		return true
	}
	checkScope := func(allowlist []string) bool {
		if len(allowlist) == 0 {
			return true
		}
		for _, rawPattern := range allowlist {
			if strings.TrimSpace(rawPattern) == "*" {
				return true
			}
		}
		if len(depTags) == 0 {
			return false
		}
		for _, depTag := range depTags {
			dt := strings.TrimSpace(depTag)
			if dt == "" {
				continue
			}
			if routingTagAllowedByPolicy(dt, allowlist) {
				return true
			}
		}
		return false
	}
	return checkScope(policy.KeyAllowedRoutingTags) &&
		checkScope(policy.ProjectAllowedRoutingTags) &&
		checkScope(policy.TeamAllowedRoutingTags)
}

func routingTagAllowedByPolicy(tag string, allowlist []string) bool {
	tag = strings.ToLower(strings.TrimSpace(tag))
	if tag == "" {
		return false
	}
	for _, raw := range allowlist {
		pat := strings.ToLower(strings.TrimSpace(raw))
		if pat == "" {
			continue
		}
		if pat == "*" || pat == tag {
			return true
		}
		if strings.HasSuffix(pat, "*") && strings.HasPrefix(tag, strings.TrimSuffix(pat, "*")) {
			return true
		}
	}
	return false
}
