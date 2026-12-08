package router

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/adapter"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/logger"
	"github.com/goroute-ai/ai-gateway-go/internal/ratelimit"
	"github.com/goroute-ai/ai-gateway-go/internal/redaction"
	"github.com/goroute-ai/ai-gateway-go/internal/security/network"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

type nonChatStreamFinalizeFn func(inTokens, outTokens int, ttftMs int64, streamErr error)

type nonChatAttemptMetaKey struct{}

type nonChatAttemptMeta struct {
	group   *domain.ModelGroup
	dropped []string
}

type nonChatDispatchFn[T any] func(ctx context.Context, dep *domain.Deployment, overrides map[string]any, finalizeStream nonChatStreamFinalizeFn) (res T, inTokens, outTokens int, totalTokens int, ok bool, err error)

type nonChatSpec[T any] struct {
	OperationLabel                string
	RequestedModel                string
	NotFoundCode                  string
	NotFoundMessage               string
	UnavailableMessage            string
	RouterReq                     *domain.CanonicalChatRequest
	EstInputTokens                int
	EstOutputTokens               int
	CapabilityFilter              func([]*domain.Deployment) []*domain.Deployment
	HoldSlotAfterReturn           bool
	NonIdempotentNoRetryTransport bool
	Operation                     domain.OperationType
	IdempotencyKey                string
	OnSelected                    func(dep *domain.Deployment)
	Prepare                       func(adp adapter.ProviderAdapter, dep *domain.Deployment) (nonChatDispatchFn[T], error)
}

func isDefinitelyNotAccepted(err error) bool {
	if err == nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	var gwErr *domain.GatewayError
	if !errors.As(err, &gwErr) || gwErr == nil {
		return false
	}
	return gwErr.DefinitelyNotAccepted || gwErr.AuthFailure
}

func canSafelyRetryNonIdempotent(
	ctx context.Context,
	callErr error,
	adp adapter.ProviderAdapter,
	op domain.OperationType,
	idempotencyKey string,
) bool {
	if errors.Is(callErr, context.Canceled) || errors.Is(ctx.Err(), context.Canceled) {
		return false
	}
	if strings.TrimSpace(idempotencyKey) != "" && adapter.SupportsIdempotencyKey(adp, op) {
		return true
	}
	return isDefinitelyNotAccepted(callErr)
}

func (rm *ReliabilityManager) recordNonIdempotentFailure(
	ctx context.Context,
	dep *domain.Deployment,
	group *domain.ModelGroup,
	activeTotal int,
	callErr error,
) {
	if errors.Is(callErr, context.Canceled) || errors.Is(ctx.Err(), context.Canceled) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return
	}
	var gwErr *domain.GatewayError
	if !errors.As(callErr, &gwErr) {
		gwErr = &domain.GatewayError{
			StatusCode: http.StatusBadGateway,
			Type:       domain.ErrorTypeUpstream,
			Code:       "upstream_transport_error",
			Message:    callErr.Error(),
			Retryable:  true,
		}
	}
	rm.recordAttemptFailure(ctx, dep, group, activeTotal, gwErr)
}

func estimateCharTokens(chars int) int {
	if chars <= 0 {
		return 0
	}
	t := chars / 4
	if t == 0 {
		t = 1
	}
	return t
}

// classifyNonChatResolutionError preserves genuine not-found responses while
// surfacing storage or routing infrastructure failures as HTTP 503 instead of
// rewriting them into misleading 404 responses.
func classifyNonChatResolutionError[T any](err error, spec nonChatSpec[T]) error {
	if err == nil {
		return nil
	}
	notFound := &domain.GatewayError{
		StatusCode: http.StatusNotFound,
		Type:       domain.ErrorTypeNotFound,
		Code:       spec.NotFoundCode,
		Message:    spec.NotFoundMessage,
	}
	if errors.Is(err, storage.ErrNotFound) {
		return notFound
	}
	var gatewayErr *domain.GatewayError
	if errors.As(err, &gatewayErr) && gatewayErr != nil {
		if gatewayErr.StatusCode == http.StatusNotFound {
			return notFound
		}
		return err
	}
	return &domain.GatewayError{
		StatusCode: http.StatusServiceUnavailable,
		Type:       domain.ErrorTypeServer,
		Code:       "routing_backend_unavailable",
		Message:    "Routing backend is unavailable",
		Retryable:  true,
	}
}

type nonChatExecState[T any] struct {
	rm                         *ReliabilityManager
	idCtx                      *domain.IdentityContext
	orgID                      string
	primaryGroup               *domain.ModelGroup
	spec                       nonChatSpec[T]
	meta                       *ExecutionMeta
	start                      time.Time
	estTotal                   int
	prioRank                   int
	isBudgeted                 bool
	maxDepth                   int
	visited                    map[string]struct{}
	queue                      []queuedHop
	lastErr                    error
	skippedDueToUnknownPricing bool
}

func executeNonChat[T any](
	ctx context.Context,
	rm *ReliabilityManager,
	idCtx *domain.IdentityContext,
	spec nonChatSpec[T],
) (T, *ExecutionMeta, error) {
	var zero T
	releaseSched, schedErr := rm.acquireSchedulerSlot(ctx, spec.RouterReq)
	if schedErr != nil {
		return zero, nil, schedErr
	}
	defer releaseSched()

	start := time.Now()
	orgID := ""
	if idCtx != nil {
		orgID = idCtx.OrgID
		if idCtx.TeamID != "" {
			ctx = WithCallerTeamID(ctx, idCtx.TeamID)
		}
	}

	routeStart := time.Now()
	mg, err := rm.intelligentRouter.ResolveExplicitModel(ctx, orgID, spec.RequestedModel)
	if err != nil {
		return zero, nil, classifyNonChatResolutionError(err, spec)
	}

	meta := &ExecutionMeta{
		RouteDecision: &RouteDecision{
			RequestedModel:   spec.RequestedModel,
			TargetGroupAlias: mg.Alias,
			ModelGroup:       mg,
			Reason:           "explicit_model",
		},
		RoutingMicros: max(time.Since(routeStart).Microseconds(), 1),
	}

	st := &nonChatExecState[T]{
		rm:           rm,
		idCtx:        idCtx,
		orgID:        orgID,
		primaryGroup: mg,
		spec:         spec,
		meta:         meta,
		start:        start,
		estTotal:     spec.EstInputTokens + spec.EstOutputTokens,
		prioRank:     requestPriorityRank(idCtx, spec.RouterReq),
		isBudgeted:   isBudgetConstrained(idCtx),
		maxDepth:     rm.effectiveMaxFallbackDepth(),
		visited:      make(map[string]struct{}),
		queue:        []queuedHop{{group: mg, depth: 0}},
	}
	if key := groupVisitKey(mg); key != "" {
		st.visited[key] = struct{}{}
	}

	for len(st.queue) > 0 {
		current := st.queue[0]
		st.queue = st.queue[1:]
		if current.group == nil {
			continue
		}
		res, done, hopErr := st.executeHop(ctx, current)
		if done {
			return res, st.meta, hopErr
		}
	}

	return zero, st.meta, finalizeNonChatExhaustedError(st.lastErr, st.isBudgeted, st.skippedDueToUnknownPricing, spec.UnavailableMessage)
}

func (st *nonChatExecState[T]) executeHop(ctx context.Context, current queuedHop) (T, bool, error) {
	var zero T
	group := current.group
	if current.depth > 0 {
		hopErr := st.rm.authorizeFallbackHop(ctx, st.idCtx, group.Alias, st.estTotal)
		if hopErr != nil {
			st.lastErr = hopErr
			return zero, false, nil //nolint:nilerr // unauthorized fallback hop is recorded in st.lastErr and skipped so remaining hops can run
		}
		st.meta.FallbackAttempted = true
		setFallbackMetaReason(st.meta, current.reason)
		logger.WarnContext(ctx, "Cross-provider fallback activated",
			slog.String("component", "router"),
			slog.String("operation", st.spec.OperationLabel),
			slog.String("primary_alias", st.primaryGroup.Alias),
			slog.String("fallback_alias", group.Alias),
			slog.String("fallback_reason", current.reason),
			slog.String("requested_model", st.spec.RequestedModel),
		)
	}

	deployments, activeTotal, snap, done, termErr := st.resolveHopDeployments(ctx, current)
	if done {
		return zero, true, termErr
	}
	if len(deployments) == 0 {
		return zero, false, nil
	}

	reconcilePriority, prioErr := st.rm.acquireDynamicPriorityCapacityWithSignals(ctx, st.idCtx, group, st.spec.RouterReq, deployments, st.estTotal, snap)
	if prioErr != nil {
		st.lastErr = prioErr
		st.rm.releaseUnusedProbes(ctx, deployments, nil)
		if isPrioritySaturationErr(prioErr) && st.rm.cfg.FallbackOnSaturation {
			st.queue = st.rm.enqueueFallbacks(ctx, st.queue, current, CategorySaturation, st.maxDepth, st.visited)
			return zero, false, nil
		}
		return zero, true, prioErr
	}

	res, groupErr, handled, termErr := st.executeHopTiers(ctx, current, deployments, activeTotal, snap, reconcilePriority)
	if handled {
		return res, true, termErr
	}

	reconcilePriority(0)
	st.rm.releaseUnusedProbes(ctx, deployments, nil)
	return zero, st.handleHopGroupError(ctx, current, groupErr), groupErr
}

func (st *nonChatExecState[T]) resolveHopDeployments(
	ctx context.Context,
	current queuedHop,
) ([]*domain.Deployment, int, *SignalSnapshot, bool, error) {
	group := current.group
	deployments, activeTotal, snap, stageSat, filterErr := st.rm.getEligibleDeploymentsDetailed(
		ctx, st.orgID, group, st.spec.RouterReq, st.estTotal, nil, false, st.prioRank, st.spec.CapabilityFilter,
	)
	if filterErr != nil {
		st.lastErr = filterErr
		appendFallbackError(st.meta, group.Alias, "", filterErr)
		cat := st.rm.classifyErr(filterErr)
		if cat == CategoryNonRetryable {
			return nil, 0, nil, true, filterErr
		}
		st.queue = st.rm.enqueueFallbacks(ctx, st.queue, current, cat, st.maxDepth, st.visited)
		return nil, 0, nil, false, nil
	}
	if len(deployments) == 0 {
		if stageSat {
			satErr := saturationGatewayError()
			st.lastErr = satErr
			appendFallbackError(st.meta, group.Alias, "", satErr)
			if !st.rm.cfg.FallbackOnSaturation {
				return nil, 0, nil, true, satErr
			}
			st.queue = st.rm.enqueueFallbacks(ctx, st.queue, current, CategorySaturation, st.maxDepth, st.visited)
			return nil, 0, nil, false, nil
		}
		st.queue = st.rm.enqueueFallbacks(ctx, st.queue, current, st.rm.classifyErr(st.lastErr), st.maxDepth, st.visited)
		return nil, 0, nil, false, nil
	}
	if st.isBudgeted {
		filtered := filterKnownPricing(deployments)
		st.rm.releaseUnusedProbes(ctx, deployments, filtered)
		if len(filtered) == 0 {
			st.skippedDueToUnknownPricing = true
			st.queue = st.rm.enqueueFallbacks(ctx, st.queue, current, CategoryGeneral, st.maxDepth, st.visited)
			return nil, 0, nil, false, nil
		}
		deployments = filtered
	}
	return deployments, activeTotal, snap, false, nil
}

func (st *nonChatExecState[T]) executeHopTiers(
	ctx context.Context,
	current queuedHop,
	deployments []*domain.Deployment,
	activeTotal int,
	snap *SignalSnapshot,
	reconcilePriority func(int),
) (T, error, bool, error) {
	var zero T
	group := current.group
	tiers := partitionByPriority(deployments)
	retryPolicy := st.rm.effectiveGroupRetryPolicy(group)
	var groupErr error

	for tierIdx, tierDeployments := range tiers {
		if tierIdx > 0 {
			recordTierStepdown(ctx, st.meta, group, tierIdx)
		}
		res, tierErr, stopGroup, handled, termErr := st.executeTierAttempts(
			ctx, current, deployments, tierDeployments, activeTotal, snap, retryPolicy, reconcilePriority,
		)
		if tierErr != nil {
			groupErr = tierErr
		}
		if handled {
			return res, groupErr, true, termErr
		}
		if stopGroup {
			break
		}
	}
	return zero, groupErr, false, nil
}

type nonChatAttemptOutcome[T any] struct {
	res       T
	err       error
	handled   bool
	termErr   error
	stopGroup bool
	stopTier  bool
}

func (st *nonChatExecState[T]) executeTierAttempts(
	ctx context.Context,
	current queuedHop,
	allDeployments []*domain.Deployment,
	tierDeployments []*domain.Deployment,
	activeTotal int,
	snap *SignalSnapshot,
	retryPolicy domain.RetryPolicy,
	reconcilePriority func(int),
) (T, error, bool, bool, error) {
	var zero T
	retryTracker := newRetryBudgetTracker(retryPolicy, len(tierDeployments))
	triedDepIDs := make([]string, 0, len(tierDeployments))
	trippedDepIDs := make(map[string]struct{})
	strategy := resolveEffectiveStrategy(current.group, st.spec.RouterReq, st.rm.cfg.AllowStrategyOverride)
	var tierErr error

	for attempt := 0; ; attempt++ {
		dep := selectNextTierDeployment(st.rm.loadBalancer, strategy, tierDeployments, triedDepIDs, trippedDepIDs, snap)
		if dep == nil {
			break
		}
		triedDepIDs = append(triedDepIDs, dep.ID)

		outcome := st.runSingleNonChatAttempt(
			ctx, current, allDeployments, tierDeployments, dep, activeTotal,
			retryTracker, attempt, triedDepIDs, trippedDepIDs, reconcilePriority,
		)
		if outcome.err != nil {
			tierErr = outcome.err
		}
		if outcome.handled {
			return outcome.res, tierErr, false, true, outcome.termErr
		}
		if outcome.stopGroup || outcome.stopTier {
			return zero, tierErr, outcome.stopGroup, false, nil
		}
	}
	return zero, tierErr, false, false, nil
}

func selectNextTierDeployment(
	lb *LoadBalancer,
	strategy domain.RoutingStrategy,
	tierDeployments []*domain.Deployment,
	triedDepIDs []string,
	trippedDepIDs map[string]struct{},
	snap *SignalSnapshot,
) *domain.Deployment {
	candidates := filterUntried(tierDeployments, triedDepIDs)
	if len(candidates) == 0 {
		candidates = filterOutDepIDs(tierDeployments, trippedDepIDs)
		if len(candidates) == 0 {
			return nil
		}
	}
	return lb.SelectWithSignals(strategy, candidates, snap)
}

func (st *nonChatExecState[T]) runSingleNonChatAttempt(
	ctx context.Context,
	current queuedHop,
	allDeployments []*domain.Deployment,
	tierDeployments []*domain.Deployment,
	dep *domain.Deployment,
	activeTotal int,
	retryTracker *retryBudgetTracker,
	attempt int,
	triedDepIDs []string,
	trippedDepIDs map[string]struct{},
	reconcilePriority func(int),
) nonChatAttemptOutcome[T] {
	adp, dispatch, reconcilePTU, relSlot, prepErr := st.prepareAttemptResources(ctx, dep, tierDeployments, triedDepIDs, trippedDepIDs)
	if prepErr != nil {
		st.lastErr = prepErr
		appendFallbackError(st.meta, current.group.Alias, dep.ID, prepErr)
		trippedDepIDs[dep.ID] = struct{}{}
		return nonChatAttemptOutcome[T]{
			err:      prepErr,
			stopTier: len(filterOutDepIDs(tierDeployments, trippedDepIDs)) == 0,
		}
	}

	if attempt > 0 {
		st.meta.RetryCount++
		logger.WarnContext(ctx, "Intra-group retry attempt triggered",
			slog.String("component", "router"),
			slog.String("operation", st.spec.OperationLabel),
			slog.Int("attempt", attempt),
			slog.String("group_alias", current.group.Alias),
			slog.String("deployment_id", dep.ID),
		)
	}

	depStart := time.Now()
	st.rm.onRequestStart(current.group, st.spec.RouterReq, dep.ID, st.spec.EstInputTokens, st.spec.EstOutputTokens)
	if st.spec.OnSelected != nil {
		metaSnap := *st.meta
		metaSnap.WinningDeployment = dep
		notifyRouteMeta(ctx, &metaSnap)
		st.spec.OnSelected(dep)
	}

	settleSuccess, finalizeStream := st.buildAttemptSettlements(ctx, current.group, dep, depStart, reconcilePTU, reconcilePriority, relSlot)
	attemptMeta := &nonChatAttemptMeta{group: current.group}
	dispatchCtx := context.WithValue(ctx, nonChatAttemptMetaKey{}, attemptMeta)
	res, actualIn, actualOut, actualTotal, okRes, callErr := dispatch(dispatchCtx, dep, current.overrides, finalizeStream)
	if !st.spec.HoldSlotAfterReturn || callErr != nil || !okRes {
		relSlot()
	}
	depLatency := time.Since(depStart).Milliseconds()

	if callErr == nil && okRes {
		if !st.spec.HoldSlotAfterReturn {
			settleSuccess(actualIn, actualOut, actualTotal, 0, depLatency)
		}
		st.rm.releaseUnusedProbes(ctx, allDeployments, []*domain.Deployment{dep})
		st.meta.WinningDeployment = dep
		if len(attemptMeta.dropped) > 0 {
			st.meta.DroppedParams = append([]string(nil), attemptMeta.dropped...)
		}
		st.meta.LatencyMs = time.Since(st.start).Milliseconds()
		return nonChatAttemptOutcome[T]{res: res, handled: true}
	}

	return st.handleFailedNonChatAttempt(
		ctx, current.group, allDeployments, tierDeployments, dep, adp,
		activeTotal, depLatency, callErr, retryTracker, attempt, triedDepIDs, trippedDepIDs,
		reconcilePTU, reconcilePriority,
	)
}

func (st *nonChatExecState[T]) prepareAttemptResources(
	ctx context.Context,
	dep *domain.Deployment,
	tierDeployments []*domain.Deployment,
	triedDepIDs []string,
	trippedDepIDs map[string]struct{},
) (adapter.ProviderAdapter, nonChatDispatchFn[T], func(int), func(), error) {
	st.rm.hydrateCredential(dep)
	adp, err := st.rm.registry.Get(dep.GlobalModel.Provider)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	dispatch, err := st.spec.Prepare(adp, dep)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	reconcilePTU, err := st.rm.acquireDeploymentPTU(ctx, st.idCtx, dep, st.estTotal)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	hasUntriedSibling := len(filterOutDepIDs(filterUntried(tierDeployments, triedDepIDs), trippedDepIDs)) > 0
	relSlot, slotOK := st.rm.acquireDeploymentSlot(ctx, dep, st.prioRank, !hasUntriedSibling)
	if !slotOK {
		reconcilePTU(0)
		return nil, nil, nil, nil, saturationGatewayError()
	}
	return adp, dispatch, reconcilePTU, relSlot, nil
}

func (st *nonChatExecState[T]) buildAttemptSettlements(
	ctx context.Context,
	group *domain.ModelGroup,
	dep *domain.Deployment,
	depStart time.Time,
	reconcilePTU func(int),
	reconcilePriority func(int),
	relSlot func(),
) (func(int, int, int, int64, int64), func(int, int, int64, error)) {
	var settleOnce sync.Once
	settleSuccess := func(inTok, outTok, totalTok int, ttftMs int64, endLatencyMs int64) {
		settleOnce.Do(func() {
			if inTok == 0 && outTok == 0 && totalTok > 0 {
				inTok = totalTok
			}
			if totalTok == 0 {
				totalTok = inTok + outTok
			}
			reconcilePTU(totalTok)
			reconcilePriority(totalTok)
			st.rm.onRequestEnd(group, st.spec.RouterReq, dep.ID, endLatencyMs, ttftMs, st.spec.EstInputTokens, st.spec.EstOutputTokens, inTok, outTok)
			st.rm.recordSuccess(context.WithoutCancel(ctx), dep)
			if st.rm.collector != nil {
				st.rm.collector.RecordDeploymentAttempt(dep.ID, dep.DeploymentName, string(dep.GlobalModel.Provider), dep.GlobalModel.ModelName, endLatencyMs, false)
			}
		})
	}
	finalizeStream := func(inTok, outTok int, ttftMs int64, streamErr error) {
		defer relSlot()
		endLatencyMs := time.Since(depStart).Milliseconds()
		if streamErr != nil && !errors.Is(streamErr, context.Canceled) {
			settleOnce.Do(func() {
				reconcilePTU(inTok + outTok)
				reconcilePriority(inTok + outTok)
				st.rm.loadBalancer.OnRequestFailure(dep.ID, endLatencyMs, isTimeoutErr(streamErr), st.spec.EstInputTokens, st.spec.EstOutputTokens)
				if st.rm.collector != nil {
					st.rm.collector.RecordDeploymentAttempt(dep.ID, dep.DeploymentName, string(dep.GlobalModel.Provider), dep.GlobalModel.ModelName, endLatencyMs, true)
				}
			})
			return
		}
		settleSuccess(inTok, outTok, inTok+outTok, ttftMs, endLatencyMs)
	}
	return settleSuccess, finalizeStream
}

func (st *nonChatExecState[T]) handleFailedNonChatAttempt(
	ctx context.Context,
	group *domain.ModelGroup,
	allDeployments []*domain.Deployment,
	tierDeployments []*domain.Deployment,
	dep *domain.Deployment,
	adp adapter.ProviderAdapter,
	activeTotal int,
	depLatency int64,
	callErr error,
	retryTracker *retryBudgetTracker,
	attempt int,
	triedDepIDs []string,
	trippedDepIDs map[string]struct{},
	reconcilePTU func(int),
	reconcilePriority func(int),
) nonChatAttemptOutcome[T] {
	if callErr == nil {
		callErr = &domain.GatewayError{
			StatusCode: http.StatusBadGateway,
			Type:       domain.ErrorTypeUpstream,
			Code:       "empty_upstream_response",
			Message:    "Upstream provider returned an empty response",
			Retryable:  true,
		}
	}
	st.rm.loadBalancer.OnRequestFailure(dep.ID, depLatency, isTimeoutErr(callErr), st.spec.EstInputTokens, st.spec.EstOutputTokens)
	if st.rm.collector != nil {
		st.rm.collector.RecordDeploymentAttempt(dep.ID, dep.DeploymentName, string(dep.GlobalModel.Provider), dep.GlobalModel.ModelName, depLatency, true)
	}
	reconcilePTU(0)

	if st.spec.NonIdempotentNoRetryTransport && !canSafelyRetryNonIdempotent(ctx, callErr, adp, st.spec.Operation, st.spec.IdempotencyKey) {
		reconcilePriority(0)
		st.rm.recordNonIdempotentFailure(ctx, dep, group, activeTotal, callErr)
		appendFallbackError(st.meta, group.Alias, dep.ID, callErr)
		st.rm.releaseUnusedProbes(ctx, allDeployments, []*domain.Deployment{dep})
		return nonChatAttemptOutcome[T]{handled: true, termErr: callErr}
	}

	hasUntriedSibling := len(filterOutDepIDs(filterUntried(tierDeployments, triedDepIDs), trippedDepIDs)) > 0
	out := st.rm.handleAttemptErrorWithPolicy(ctx, dep, group, activeTotal, callErr, retryTracker, attempt, hasUntriedSibling)
	st.lastErr = out.normalizedErr
	appendFallbackError(st.meta, group.Alias, dep.ID, out.normalizedErr)
	if out.tripped {
		trippedDepIDs[dep.ID] = struct{}{}
	}
	if out.terminalErr != nil {
		st.rm.releaseUnusedProbes(ctx, allDeployments, []*domain.Deployment{dep})
		return nonChatAttemptOutcome[T]{err: out.normalizedErr, handled: true, termErr: out.terminalErr}
	}
	return nonChatAttemptOutcome[T]{
		err:       out.normalizedErr,
		stopGroup: out.stopGroup,
		stopTier:  out.stopTier,
	}
}

func (st *nonChatExecState[T]) handleHopGroupError(ctx context.Context, current queuedHop, groupErr error) bool {
	if isPrioritySaturationErr(groupErr) {
		if !st.rm.cfg.FallbackOnSaturation {
			return true
		}
		st.queue = st.rm.enqueueFallbacks(ctx, st.queue, current, CategorySaturation, st.maxDepth, st.visited)
		return false
	}
	cat := st.rm.classifyErr(groupErr)
	if cat == CategoryNonRetryable && groupErr != nil {
		return true
	}
	st.queue = st.rm.enqueueFallbacks(ctx, st.queue, current, cat, st.maxDepth, st.visited)
	return false
}

func finalizeNonChatExhaustedError(lastErr error, isBudgeted, skippedDueToUnknownPricing bool, unavailableMsg string) error {
	if lastErr != nil {
		return lastErr
	}
	if isBudgeted && skippedDueToUnknownPricing {
		return &domain.GatewayError{
			StatusCode: http.StatusForbidden,
			Type:       domain.ErrorTypePermission,
			Code:       "pricing_unknown_budget_restricted",
			Message:    "Request rejected: caller has strict budget enforcement enabled, but selected model deployment has unverified/unknown pricing",
		}
	}
	return &domain.GatewayError{
		StatusCode: http.StatusServiceUnavailable,
		Type:       domain.ErrorTypeUpstream,
		Code:       "all_deployments_unavailable",
		Message:    unavailableMsg,
	}
}

// ExecuteEmbeddings routes and executes a `/v1/embeddings` request with retries and fallbacks.
func (rm *ReliabilityManager) ExecuteEmbeddings(ctx context.Context, idCtx *domain.IdentityContext, req *domain.CanonicalEmbeddingRequest) (*domain.CanonicalEmbeddingResponse, *ExecutionMeta, error) {
	chars := 0
	for _, s := range req.Input {
		chars += len(s)
	}
	return executeNonChat(ctx, rm, idCtx, nonChatSpec[*domain.CanonicalEmbeddingResponse]{
		OperationLabel:     "embeddings",
		RequestedModel:     req.Model,
		NotFoundCode:       "embedding_model_not_found",
		NotFoundMessage:    "No active embedding model group configured for: " + req.Model,
		UnavailableMessage: "All primary and fallback embedding deployments are currently unavailable or in cooldown",
		RouterReq: &domain.CanonicalChatRequest{
			RequestID:         req.RequestID,
			Model:             req.Model,
			User:              req.User,
			GoRouteExtensions: req.GoRouteExtensions,
		},
		EstInputTokens: estimateCharTokens(chars),
		CapabilityFilter: func(deps []*domain.Deployment) []*domain.Deployment {
			return filterByCapability(deps, func(caps domain.ModelCapabilities) domain.CapabilityState {
				return caps.Embeddings
			})
		},
		Prepare: func(adp adapter.ProviderAdapter, dep *domain.Deployment) (nonChatDispatchFn[*domain.CanonicalEmbeddingResponse], error) {
			if opErr := checkDeploymentOperation(adp, dep, domain.OperationEmbedding); opErr != nil {
				return nil, opErr
			}
			return func(callCtx context.Context, d *domain.Deployment, _ map[string]any, _ nonChatStreamFinalizeFn) (*domain.CanonicalEmbeddingResponse, int, int, int, bool, error) {
				reqCopy := *req
				reqCopy.ResolvedModel = d.GlobalModel.ModelName
				spanCtx, span := rm.startGenAIClientSpan(callCtx, "embeddings", d)
				depCtx, depCancel := withDeploymentTimeout(spanCtx, d)
				markProviderDispatch(depCtx, d)
				resp, callErr := adp.Embeddings(depCtx, d, &reqCopy)
				depCancel()
				var usage *domain.TokenUsage
				if resp != nil {
					usage = &resp.Usage
				}
				rm.finishGenAIClientSpan(spanCtx, span, usage, callErr)
				if callErr != nil || resp == nil {
					return nil, 0, 0, 0, false, callErr
				}
				return resp, resp.Usage.PromptTokens, resp.Usage.CompletionTokens, resp.Usage.TotalTokens, true, nil
			}, nil
		},
	})
}

// ExecuteModeration routes and executes a `/v1/moderations` request.
func (rm *ReliabilityManager) ExecuteModeration(ctx context.Context, idCtx *domain.IdentityContext, req *domain.CanonicalModerationRequest) (*domain.CanonicalModerationResponse, *ExecutionMeta, error) {
	chars := 0
	for _, s := range req.Input {
		chars += len(s)
	}
	return executeNonChat(ctx, rm, idCtx, nonChatSpec[*domain.CanonicalModerationResponse]{
		OperationLabel:     "moderation",
		RequestedModel:     req.Model,
		NotFoundCode:       "moderation_model_not_found",
		NotFoundMessage:    "No active moderation model group configured for: " + req.Model,
		UnavailableMessage: "All primary and fallback moderation deployments are currently unavailable or in cooldown",
		RouterReq: &domain.CanonicalChatRequest{
			RequestID:         req.RequestID,
			Model:             req.Model,
			GoRouteExtensions: req.GoRouteExtensions,
		},
		EstInputTokens: estimateCharTokens(chars),
		CapabilityFilter: func(deps []*domain.Deployment) []*domain.Deployment {
			return filterByCapability(deps, func(caps domain.ModelCapabilities) domain.CapabilityState {
				return caps.Moderation
			})
		},
		Prepare: func(adp adapter.ProviderAdapter, dep *domain.Deployment) (nonChatDispatchFn[*domain.CanonicalModerationResponse], error) {
			if opErr := checkDeploymentOperation(adp, dep, domain.OperationModeration); opErr != nil {
				return nil, opErr
			}
			modAdp, ok := adp.(adapter.ModerationAdapter)
			if !ok {
				return nil, &domain.GatewayError{
					StatusCode: http.StatusNotImplemented,
					Type:       domain.ErrorTypeInvalidRequest,
					Code:       "moderation_not_supported",
					Message:    "Provider " + string(dep.GlobalModel.Provider) + " does not support moderation",
				}
			}
			return func(callCtx context.Context, d *domain.Deployment, _ map[string]any, _ nonChatStreamFinalizeFn) (*domain.CanonicalModerationResponse, int, int, int, bool, error) {
				reqCopy := *req
				reqCopy.ResolvedModel = d.GlobalModel.ModelName
				spanCtx, span := rm.startGenAIClientSpan(callCtx, "moderation", d)
				depCtx, depCancel := withDeploymentTimeout(spanCtx, d)
				resp, callErr := modAdp.Moderate(depCtx, d, &reqCopy)
				depCancel()
				rm.finishGenAIClientSpan(spanCtx, span, nil, callErr)
				if callErr != nil || resp == nil {
					return nil, 0, 0, 0, false, callErr
				}
				return resp, 0, 0, 0, true, nil
			}, nil
		},
	})
}

func completionRouterReq(req *domain.CanonicalCompletionRequest) (*domain.CanonicalChatRequest, int, int) {
	promptText := strings.Join(req.Prompt.Strings, "\n\n")
	estIn := ratelimit.EstimateRequestTokens(&domain.CanonicalChatRequest{
		Model:    req.Model,
		Messages: []domain.CanonicalMessage{{Role: "user", Content: promptText}},
	})
	estOut := 0
	if req.MaxTokens != nil && *req.MaxTokens > 0 {
		estOut = *req.MaxTokens
	}
	return &domain.CanonicalChatRequest{
		RequestID:         req.RequestID,
		Model:             req.Model,
		MaxTokens:         req.MaxTokens,
		Temperature:       req.Temperature,
		TopP:              req.TopP,
		Stream:            req.Stream,
		Stop:              req.Stop,
		User:              req.User,
		Metadata:          req.Metadata,
		GoRouteExtensions: req.GoRouteExtensions,
	}, estIn, estOut
}

// ExecuteCompletion routes and executes a legacy `/v1/completions` request, falling back to ChatCompletion promotion if needed.
func (rm *ReliabilityManager) ExecuteCompletion(ctx context.Context, idCtx *domain.IdentityContext, req *domain.CanonicalCompletionRequest) (*domain.CanonicalCompletionResponse, *ExecutionMeta, error) {
	routerReq, estIn, estOut := completionRouterReq(req)
	return executeNonChat(ctx, rm, idCtx, nonChatSpec[*domain.CanonicalCompletionResponse]{
		OperationLabel:     "completion",
		RequestedModel:     req.Model,
		NotFoundCode:       "completion_model_not_found",
		NotFoundMessage:    "No active model group configured for: " + req.Model,
		UnavailableMessage: "All primary and fallback completion deployments are currently unavailable or in cooldown",
		RouterReq:          routerReq,
		EstInputTokens:     estIn,
		EstOutputTokens:    estOut,
		Prepare: func(adp adapter.ProviderAdapter, dep *domain.Deployment) (nonChatDispatchFn[*domain.CanonicalCompletionResponse], error) {
			if opErr := checkDeploymentOperation(adp, dep, domain.OperationCompletion); opErr != nil {
				return nil, opErr
			}
			return func(callCtx context.Context, d *domain.Deployment, overrides map[string]any, _ nonChatStreamFinalizeFn) (*domain.CanonicalCompletionResponse, int, int, int, bool, error) {
				reqCopy := *req
				reqCopy.ResolvedModel = d.GlobalModel.ModelName

				var resp *domain.CanonicalCompletionResponse
				var callErr error
				if compAdp, ok := adp.(adapter.CompletionAdapter); ok {
					spanCtx, span := rm.startGenAIClientSpan(callCtx, "text_completion", d)
					depCtx, depCancel := withDeploymentTimeout(spanCtx, d)
					resp, callErr = compAdp.TextCompletion(depCtx, d, &reqCopy)
					depCancel()
					var usage *domain.TokenUsage
					if resp != nil {
						usage = &resp.Usage
					}
					rm.finishGenAIClientSpan(spanCtx, span, usage, callErr)
				} else {
					promptText := strings.Join(req.Prompt.Strings, "\n\n")
					rawChatReq := applyFallbackOverrides(&domain.CanonicalChatRequest{
						RequestID:         req.RequestID,
						Model:             req.Model,
						ResolvedModel:     d.GlobalModel.ModelName,
						Messages:          []domain.CanonicalMessage{{Role: "user", Content: promptText}},
						MaxTokens:         req.MaxTokens,
						Temperature:       req.Temperature,
						TopP:              req.TopP,
						Stop:              req.Stop,
						User:              req.User,
						Metadata:          req.Metadata,
						GoRouteExtensions: req.GoRouteExtensions,
					}, overrides)
					am, _ := callCtx.Value(nonChatAttemptMetaKey{}).(*nonChatAttemptMeta)
					var depGroup *domain.ModelGroup
					if am != nil {
						depGroup = am.group
					}
					dropEnabled := resolveDropUnsupportedParams(rm.cfg.DropUnsupportedParams, depGroup, rawChatReq)
					chatReq, dropped := sanitizeRequestForDeployment(rawChatReq, d, dropEnabled)
					chatReq.ResolvedModel = d.GlobalModel.ModelName
					if len(dropped) > 0 {
						if am != nil {
							am.dropped = dropped
						}
						notifyDroppedParams(callCtx, dropped)
					}
					spanCtx, span := rm.startGenAIClientSpan(callCtx, "chat", d)
					depCtx, depCancel := withDeploymentTimeout(spanCtx, d)
					markProviderDispatch(depCtx, d)
					chatResp, cErr := adp.ChatCompletion(depCtx, d, &chatReq)
					depCancel()
					var usage *domain.TokenUsage
					if chatResp != nil {
						usage = &chatResp.Usage
					}
					rm.finishGenAIClientSpan(spanCtx, span, usage, cErr)
					if cErr != nil {
						callErr = cErr
					} else if chatResp != nil {
						choices := make([]domain.CanonicalCompletionChoice, len(chatResp.Choices))
						for i, c := range chatResp.Choices {
							choices[i] = domain.CanonicalCompletionChoice{
								Index:        c.Index,
								Text:         c.Message.Content,
								FinishReason: c.FinishReason,
							}
						}
						resp = &domain.CanonicalCompletionResponse{
							ID:       chatResp.ID,
							Model:    chatResp.Model,
							Provider: chatResp.Provider,
							Choices:  choices,
							Usage:    chatResp.Usage,
						}
					}
				}
				if callErr != nil || resp == nil {
					return nil, 0, 0, 0, false, callErr
				}
				return resp, resp.Usage.PromptTokens, resp.Usage.CompletionTokens, resp.Usage.TotalTokens, true, nil
			}, nil
		},
	})
}

// ExecuteCompletionStream routes and executes a streaming legacy `/v1/completions` request.
func (rm *ReliabilityManager) ExecuteCompletionStream(ctx context.Context, idCtx *domain.IdentityContext, req *domain.CanonicalCompletionRequest) (<-chan domain.CanonicalStreamChunk, *ExecutionMeta, error) {
	return rm.ExecuteCompletionStreamWithCallback(ctx, idCtx, req, nil)
}

// ExecuteCompletionStreamWithCallback routes and executes a streaming legacy `/v1/completions` request, invoking onSelected before upstream dispatch.
func (rm *ReliabilityManager) ExecuteCompletionStreamWithCallback(ctx context.Context, idCtx *domain.IdentityContext, req *domain.CanonicalCompletionRequest, onSelected func(*domain.Deployment)) (<-chan domain.CanonicalStreamChunk, *ExecutionMeta, error) {
	ctx = network.WithStreamingRequest(ctx)
	routerReq, estIn, estOut := completionRouterReq(req)
	return executeNonChat(ctx, rm, idCtx, nonChatSpec[<-chan domain.CanonicalStreamChunk]{
		OperationLabel:      "completion_stream",
		RequestedModel:      req.Model,
		NotFoundCode:        "completion_model_not_found",
		NotFoundMessage:     "No active model group configured for: " + req.Model,
		UnavailableMessage:  "All primary and fallback completion deployments are currently unavailable or in cooldown",
		RouterReq:           routerReq,
		EstInputTokens:      estIn,
		EstOutputTokens:     estOut,
		HoldSlotAfterReturn: true,
		OnSelected:          onSelected,
		Prepare: func(adp adapter.ProviderAdapter, dep *domain.Deployment) (nonChatDispatchFn[<-chan domain.CanonicalStreamChunk], error) {
			if opErr := checkDeploymentOperation(adp, dep, domain.OperationCompletion); opErr != nil {
				return nil, opErr
			}
			streamCompAdp, ok := adp.(adapter.StreamingCompletionAdapter)
			if !ok {
				return nil, &domain.GatewayError{
					StatusCode: http.StatusBadRequest,
					Type:       domain.ErrorTypeInvalidRequest,
					Code:       "unsupported_capability",
					Message:    "Provider " + string(dep.GlobalModel.Provider) + " does not support streaming text completions",
					Provider:   dep.GlobalModel.Provider,
				}
			}
			return func(callCtx context.Context, d *domain.Deployment, _ map[string]any, finalizeStream nonChatStreamFinalizeFn) (<-chan domain.CanonicalStreamChunk, int, int, int, bool, error) {
				reqCopy := *req
				reqCopy.ResolvedModel = d.GlobalModel.ModelName
				spanCtx, span := rm.startGenAIClientSpan(callCtx, "text_completion", d)
				depCtx, depCancel := rm.withStreamDeploymentTimeouts(spanCtx, d)
				markProviderDispatch(depCtx, d)
				streamStart := time.Now()
				ch, callErr := streamCompAdp.StreamTextCompletion(depCtx, d, &reqCopy)
				rm.finishGenAIClientSpan(spanCtx, span, nil, callErr)
				if callErr != nil || ch == nil {
					depCancel()
					return nil, 0, 0, 0, false, callErr
				}
				outCh := make(chan domain.CanonicalStreamChunk, 16)
				go relayCompletionStream(depCtx, depCancel, d, streamStart, ch, outCh, finalizeStream)
				return outCh, 0, 0, 0, true, nil
			}, nil
		},
	})
}

func recoverCompletionStreamRelayPanic(dep *domain.Deployment, outCh chan<- domain.CanonicalStreamChunk, rec any) error {
	depID := ""
	if dep != nil {
		depID = dep.ID
	}
	logger.Error("Recovered panic in text completion stream relay",
		slog.String("component", "router"),
		slog.String("deployment_id", depID),
		slog.String("panic", redaction.ScrubString(fmt.Sprint(rec))),
	)
	streamErr := &domain.GatewayError{
		StatusCode: http.StatusInternalServerError,
		Type:       domain.ErrorTypeServer,
		Code:       "internal_error",
		Message:    "internal text completion stream error",
	}
	select {
	case outCh <- domain.CanonicalStreamChunk{Err: streamErr}:
	default:
	}
	return streamErr
}

func updateCompletionStreamUsage(usage *domain.TokenUsage, lastIn, lastOut *int) {
	if usage == nil {
		return
	}
	if usage.PromptTokens > 0 {
		*lastIn = usage.PromptTokens
	}
	if usage.CompletionTokens > 0 {
		*lastOut = usage.CompletionTokens
	}
}

func finalizeCompletionStreamRelay(
	depCtx context.Context,
	depCancel context.CancelFunc,
	finalizeStream nonChatStreamFinalizeFn,
	lastIn, lastOut int,
	ttftMs int64,
	chunkStreamErr error,
) {
	streamErr := chunkStreamErr
	if streamErr == nil {
		if err := depCtx.Err(); err != nil && !errors.Is(err, context.Canceled) {
			streamErr = err
		}
	}
	if depCancel != nil {
		depCancel()
	}
	if finalizeStream != nil {
		finalizeStream(lastIn, lastOut, ttftMs, streamErr)
	}
}

func relayCompletionStream(
	depCtx context.Context,
	depCancel context.CancelFunc,
	dep *domain.Deployment,
	streamStart time.Time,
	inCh <-chan domain.CanonicalStreamChunk,
	outCh chan<- domain.CanonicalStreamChunk,
	finalizeStream nonChatStreamFinalizeFn,
) {
	var (
		lastIn         int
		lastOut        int
		ttftMs         int64
		gotChunk       bool
		chunkStreamErr error
	)
	defer close(outCh)
	defer func() {
		finalizeCompletionStreamRelay(depCtx, depCancel, finalizeStream, lastIn, lastOut, ttftMs, chunkStreamErr)
	}()
	defer func() {
		if rec := recover(); rec != nil {
			chunkStreamErr = recoverCompletionStreamRelayPanic(dep, outCh, rec)
		}
	}()
	for {
		select {
		case chunk, open := <-inCh:
			if !open {
				return
			}
			if chunk.Err != nil {
				chunkStreamErr = chunk.Err
			} else if !gotChunk {
				gotChunk = true
				ttftMs = time.Since(streamStart).Milliseconds()
			}
			updateCompletionStreamUsage(chunk.Usage, &lastIn, &lastOut)
			select {
			case outCh <- chunk:
			case <-depCtx.Done():
				return
			}
			if chunk.Err != nil {
				return
			}
		case <-depCtx.Done():
			return
		}
	}
}

// ExecuteAudioTranscription routes and executes audio transcription or translation requests.
func (rm *ReliabilityManager) ExecuteAudioTranscription(ctx context.Context, idCtx *domain.IdentityContext, req *domain.CanonicalAudioTranscriptionRequest) (*domain.CanonicalAudioResponse, *ExecutionMeta, error) {
	return executeNonChat(ctx, rm, idCtx, nonChatSpec[*domain.CanonicalAudioResponse]{
		OperationLabel:     "audio_transcription",
		RequestedModel:     req.Model,
		NotFoundCode:       "audio_model_not_found",
		NotFoundMessage:    "No active model group configured for: " + req.Model,
		UnavailableMessage: "All primary and fallback audio transcription deployments are currently unavailable or in cooldown",
		RouterReq: &domain.CanonicalChatRequest{
			RequestID:         req.RequestID,
			Model:             req.Model,
			GoRouteExtensions: req.GoRouteExtensions,
		},
		EstInputTokens: estimateCharTokens(len(req.Prompt)),
		CapabilityFilter: func(deps []*domain.Deployment) []*domain.Deployment {
			return filterByCapability(deps, func(caps domain.ModelCapabilities) domain.CapabilityState {
				return caps.AudioSTT
			})
		},
		Prepare: func(adp adapter.ProviderAdapter, dep *domain.Deployment) (nonChatDispatchFn[*domain.CanonicalAudioResponse], error) {
			if opErr := checkDeploymentOperation(adp, dep, domain.OperationAudioSTT); opErr != nil {
				return nil, opErr
			}
			audioAdp, ok := adp.(adapter.AudioAdapter)
			if !ok {
				return nil, &domain.GatewayError{
					StatusCode: http.StatusNotImplemented,
					Type:       domain.ErrorTypeInvalidRequest,
					Code:       "audio_stt_not_supported",
					Message:    "Provider " + string(dep.GlobalModel.Provider) + " does not support audio transcription",
				}
			}
			return func(callCtx context.Context, d *domain.Deployment, _ map[string]any, _ nonChatStreamFinalizeFn) (*domain.CanonicalAudioResponse, int, int, int, bool, error) {
				reqCopy := *req
				reqCopy.ResolvedModel = d.GlobalModel.ModelName
				spanCtx, span := rm.startGenAIClientSpan(callCtx, "audio_transcription", d)
				depCtx, depCancel := withDeploymentTimeout(spanCtx, d)
				resp, callErr := audioAdp.TranscribeAudio(depCtx, d, &reqCopy)
				depCancel()
				rm.finishGenAIClientSpan(spanCtx, span, nil, callErr)
				if callErr != nil || resp == nil {
					return nil, 0, 0, 0, false, callErr
				}
				return resp, 0, 0, 0, true, nil
			}, nil
		},
	})
}

type speechStreamResult struct {
	stream      io.ReadCloser
	contentType string
}

// ExecuteAudioSpeech routes and executes a text-to-speech request, returning an audio stream.
func (rm *ReliabilityManager) ExecuteAudioSpeech(ctx context.Context, idCtx *domain.IdentityContext, req *domain.CanonicalAudioSpeechRequest) (io.ReadCloser, string, *ExecutionMeta, error) {
	ctx = network.WithStreamingRequest(ctx)
	res, meta, err := executeNonChat(ctx, rm, idCtx, nonChatSpec[speechStreamResult]{
		OperationLabel:     "audio_speech",
		RequestedModel:     req.Model,
		NotFoundCode:       "speech_model_not_found",
		NotFoundMessage:    "No active model group configured for: " + req.Model,
		UnavailableMessage: "All primary and fallback speech deployments are currently unavailable or in cooldown",
		RouterReq: &domain.CanonicalChatRequest{
			RequestID:         req.RequestID,
			Model:             req.Model,
			GoRouteExtensions: req.GoRouteExtensions,
		},
		EstInputTokens:                estimateCharTokens(len(req.Input)),
		HoldSlotAfterReturn:           true,
		NonIdempotentNoRetryTransport: true,
		Operation:                     domain.OperationAudioTTS,
		IdempotencyKey:                req.IdempotencyKey,
		CapabilityFilter: func(deps []*domain.Deployment) []*domain.Deployment {
			return filterByCapability(deps, func(caps domain.ModelCapabilities) domain.CapabilityState {
				return caps.AudioTTS
			})
		},
		Prepare: func(adp adapter.ProviderAdapter, dep *domain.Deployment) (nonChatDispatchFn[speechStreamResult], error) {
			if opErr := checkDeploymentOperation(adp, dep, domain.OperationAudioTTS); opErr != nil {
				return nil, opErr
			}
			audioAdp, ok := adp.(adapter.AudioAdapter)
			if !ok {
				return nil, &domain.GatewayError{
					StatusCode: http.StatusNotImplemented,
					Type:       domain.ErrorTypeInvalidRequest,
					Code:       "audio_tts_not_supported",
					Message:    "Provider " + string(dep.GlobalModel.Provider) + " does not support text-to-speech",
				}
			}
			return func(callCtx context.Context, d *domain.Deployment, _ map[string]any, finalizeStream nonChatStreamFinalizeFn) (speechStreamResult, int, int, int, bool, error) {
				reqCopy := *req
				reqCopy.ResolvedModel = d.GlobalModel.ModelName
				spanCtx, span := rm.startGenAIClientSpan(callCtx, "audio_speech", d)
				depCtx, depCancel := rm.withStreamDeploymentTimeouts(spanCtx, d)
				markProviderDispatch(depCtx, d)
				stream, contentType, callErr := audioAdp.GenerateSpeech(depCtx, d, &reqCopy)
				rm.finishGenAIClientSpan(spanCtx, span, nil, callErr)
				if callErr != nil || stream == nil {
					depCancel()
					return speechStreamResult{}, 0, 0, 0, false, callErr
				}
				return speechStreamResult{
					stream: &cancelReadCloser{
						ReadCloser: stream,
						cancel:     depCancel,
						onClose: func() {
							var streamErr error
							if err := depCtx.Err(); err != nil && !errors.Is(err, context.Canceled) {
								streamErr = err
							}
							finalizeStream(0, 0, 0, streamErr)
						},
					},
					contentType: contentType,
				}, 0, 0, 0, true, nil
			}, nil
		},
	})
	if err != nil {
		return nil, "", meta, err
	}
	return res.stream, res.contentType, meta, nil
}

// ExecuteImage routes and executes an image generation request with idempotency protection.
func (rm *ReliabilityManager) ExecuteImage(ctx context.Context, idCtx *domain.IdentityContext, req *domain.CanonicalImageRequest) (*domain.CanonicalImageResponse, *ExecutionMeta, error) {
	imgOp := domain.OperationImageGeneration
	switch req.Operation {
	case "edit":
		imgOp = domain.OperationImageEdit
	case "variation":
		imgOp = domain.OperationImageVariation
	}
	return executeNonChat(ctx, rm, idCtx, nonChatSpec[*domain.CanonicalImageResponse]{
		OperationLabel:     "image",
		RequestedModel:     req.Model,
		NotFoundCode:       "image_model_not_found",
		NotFoundMessage:    "No active model group configured for: " + req.Model,
		UnavailableMessage: "All primary and fallback image deployments are currently unavailable or in cooldown",
		RouterReq: &domain.CanonicalChatRequest{
			RequestID:         req.RequestID,
			Model:             req.Model,
			User:              req.User,
			GoRouteExtensions: req.GoRouteExtensions,
		},
		EstInputTokens:                estimateCharTokens(len(req.Prompt)),
		NonIdempotentNoRetryTransport: true,
		Operation:                     imgOp,
		IdempotencyKey:                req.IdempotencyKey,
		CapabilityFilter: func(deps []*domain.Deployment) []*domain.Deployment {
			return filterByCapability(deps, func(caps domain.ModelCapabilities) domain.CapabilityState {
				return caps.ImageGen
			})
		},
		Prepare: func(adp adapter.ProviderAdapter, dep *domain.Deployment) (nonChatDispatchFn[*domain.CanonicalImageResponse], error) {
			if opErr := checkDeploymentOperation(adp, dep, imgOp); opErr != nil {
				return nil, opErr
			}
			imgAdp, ok := adp.(adapter.ImageAdapter)
			if !ok {
				return nil, &domain.GatewayError{
					StatusCode: http.StatusNotImplemented,
					Type:       domain.ErrorTypeInvalidRequest,
					Code:       "image_gen_not_supported",
					Message:    "Provider " + string(dep.GlobalModel.Provider) + " does not support image generation",
				}
			}
			return func(callCtx context.Context, d *domain.Deployment, _ map[string]any, _ nonChatStreamFinalizeFn) (*domain.CanonicalImageResponse, int, int, int, bool, error) {
				reqCopy := *req
				reqCopy.ResolvedModel = d.GlobalModel.ModelName
				spanCtx, span := rm.startGenAIClientSpan(callCtx, "image_generation", d)
				depCtx, depCancel := withDeploymentTimeout(spanCtx, d)
				resp, callErr := imgAdp.GenerateImage(depCtx, d, &reqCopy)
				depCancel()
				rm.finishGenAIClientSpan(spanCtx, span, nil, callErr)
				if callErr != nil || resp == nil {
					return nil, 0, 0, 0, false, callErr
				}
				return resp, 0, 0, 0, true, nil
			}, nil
		},
	})
}
