package admission

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/finops"
	"github.com/goroute-ai/ai-gateway-go/internal/httpx"
	"github.com/goroute-ai/ai-gateway-go/internal/logger"
	"github.com/goroute-ai/ai-gateway-go/internal/observability"
	"github.com/goroute-ai/ai-gateway-go/internal/ratelimit"
)

const defaultBudgetExceededThrottlePct = 0.10

// BudgetPolicyAcquisition summarizes the result of budget-policy admission,
// including settlement callbacks, effective model (if budget fallback applied),
// throttle state, and rate-limit response header metadata.
type BudgetPolicyAcquisition struct {
	EffectiveModel  string
	ReleaseQuota    func(actualTokens int, overrideCostMicros int64)
	ReleaseUsage    func(actualInput, actualOutput int, overrideCostMicros int64)
	CancelQuota     func()
	RateLimitMeta   *domain.RateLimitHeaderMetadata
	Throttled       bool
	FallbackApplied bool
}

// QuotaSettlementHandle settles an admitted quota reservation exactly once.
// Reconcile applies authoritative usage; Cancel releases the reservation after a
// pre-dispatch failure without treating negative upstream usage as a refund sentinel.
type QuotaSettlementHandle struct {
	reconcile func(actualInput, actualOutput int, overrideCostMicros int64)
	cancel    func()
}

// Reconcile settles the reservation with actual input/output tokens and cost in micro-dollars.
func (h QuotaSettlementHandle) Reconcile(actualInput, actualOutput int, overrideCostMicros int64) {
	if h.reconcile != nil {
		h.reconcile(actualInput, actualOutput, overrideCostMicros)
	}
}

// Cancel releases the reservation without recording billable spend.
func (h QuotaSettlementHandle) Cancel() {
	if h.cancel != nil {
		h.cancel()
	}
}

// RequestBudgetEstimator computes the pre-dispatch integer micro-dollar upper
// bound and whether the model is an attested all-zero-cost model.
type RequestBudgetEstimator func(ctx context.Context, orgID string) (reserveMicros int64, attestedZeroCost bool, err error)

// LegacyReleaseFromUsage adapts a QuotaSettlementHandle into the legacy
// (actualTokens, overrideCostMicros) release callback signature.
func LegacyReleaseFromUsage(handle QuotaSettlementHandle) func(actualTokens int, overrideCostMicros int64) {
	if handle.reconcile == nil && handle.cancel == nil {
		return nil
	}
	return func(actualTokens int, overrideCostMicros int64) {
		if actualTokens < 0 {
			handle.Cancel()
			return
		}
		handle.Reconcile(actualTokens, 0, overrideCostMicros)
	}
}

func (s *Service) budgetExceededThrottlePct() float64 {
	if s != nil {
		if pct := s.config().BudgetExceededThrottlePct; pct > 0 {
			return pct
		}
	}
	return defaultBudgetExceededThrottlePct
}

// ApplyBudgetPolicyHeaders writes rate-limit, budget-throttle, and
// budget-fallback response headers onto w.
func ApplyBudgetPolicyHeaders(w http.ResponseWriter, originalModel string, acq BudgetPolicyAcquisition) {
	if w == nil {
		return
	}
	httpx.WriteRateLimitHeaders(w, acq.RateLimitMeta)
	if acq.Throttled {
		w.Header().Set("X-Gateway-Budget-Throttled", "true")
	}
	if acq.FallbackApplied && acq.EffectiveModel != "" {
		w.Header().Set("X-Gateway-Budget-Fallback", acq.EffectiveModel)
		if originalModel != "" {
			w.Header().Set("X-Gateway-Original-Model", originalModel)
		}
	}
}

// IsBudgetRejectionError reports whether err is a budget-exceeded GatewayError.
func IsBudgetRejectionError(err error) bool {
	if err == nil {
		return false
	}
	gwErr, ok := errors.AsType[*domain.GatewayError](err)
	return ok && gwErr != nil && gwErr.Type == domain.ErrorTypeBudgetExceeded
}

// MarkScopeBudgetExhausted marks the specific exhausted scope on a copy of id
// when throttle-on-budget-exceeded is enabled for that scope.
func MarkScopeBudgetExhausted(id *domain.IdentityContext, err error) (*domain.IdentityContext, bool) {
	if id == nil || err == nil {
		return id, false
	}
	gwErr, ok := errors.AsType[*domain.GatewayError](err)
	if !ok || gwErr == nil || gwErr.Type != domain.ErrorTypeBudgetExceeded {
		return id, false
	}
	clone := *id
	var marked bool
	switch strings.ToLower(strings.TrimSpace(gwErr.Code)) {
	case "key_budget_exceeded":
		marked = markScopeSpentAtCap(clone.KeyThrottleOnBudgetExceeded, clone.KeyMaxBudgetMicros, clone.KeyRPMLimit, clone.KeyTPMLimit, &clone.KeySpentMicros)
	case "team_budget_exceeded":
		marked = markScopeSpentAtCap(clone.TeamThrottleOnBudgetExceeded, clone.TeamMaxBudgetMicros, clone.TeamRPMLimit, clone.TeamTPMLimit, &clone.TeamSpentMicros)
	case "user_budget_exceeded":
		marked = markScopeSpentAtCap(clone.UserThrottleOnBudgetExceeded, clone.UserMaxBudgetMicros, clone.UserRPMLimit, clone.UserTPMLimit, &clone.UserSpentMicros)
	case "org_budget_exceeded":
		marked = markScopeSpentAtCap(clone.OrgThrottleOnBudgetExceeded, clone.OrgMaxBudgetMicros, clone.OrgRPMLimit, clone.OrgTPMLimit, &clone.OrgSpentMicros)
	}
	if !marked {
		return id, false
	}
	return &clone, true
}

func markScopeSpentAtCap(throttleEnabled bool, maxBudget int64, rpmLimit, tpmLimit int, spent *int64) bool {
	if !throttleEnabled || maxBudget <= 0 || (rpmLimit <= 0 && tpmLimit <= 0) {
		return false
	}
	*spent = maxBudget
	return true
}

// HasBudgetFallbacksForModel reports whether any identity scope defines budget
// fallback models for model.
func HasBudgetFallbacksForModel(id *domain.IdentityContext, model string) bool {
	if id == nil {
		return false
	}
	m := strings.TrimSpace(model)
	if m == "" {
		return false
	}
	return len(id.KeyBudgetFallbacks[m]) > 0 ||
		len(id.TeamBudgetFallbacks[m]) > 0 ||
		len(id.UserBudgetFallbacks[m]) > 0 ||
		len(id.OrgBudgetFallbacks[m]) > 0
}

// CheckModelDeploymentBudget verifies that at least one active deployment (or
// provider budget) for model has remaining budget.
func (s *Service) CheckModelDeploymentBudget(ctx context.Context, orgID, model string) error {
	if s == nil || s.deps.DepBudgets == nil || s.deps.Store == nil || strings.TrimSpace(orgID) == "" {
		return nil
	}
	providerCaps := s.config().ProviderBudgets
	mg, err := s.deps.Store.GetModelGroupByAlias(ctx, orgID, model)
	if err == nil && mg != nil && mg.IsActive {
		return s.checkGroupDeploymentBudgets(ctx, orgID, model, mg.ID, providerCaps)
	}
	return s.checkSyntheticProviderBudget(ctx, orgID, model, providerCaps)
}

func (s *Service) checkGroupDeploymentBudgets(ctx context.Context, orgID, model, groupID string, providerCaps map[string]int64) error {
	deps, _ := s.deps.Store.ListDeploymentsByGroup(ctx, groupID)
	if len(deps) == 0 {
		return nil
	}
	activeCount := 0
	withinBudgetCount := 0
	for _, dep := range deps {
		if dep == nil || dep.Status == domain.DeploymentStatusDisabled {
			continue
		}
		activeCount++
		if s.deps.DepBudgets.IsWithinBudget(ctx, orgID, dep, providerCaps) {
			withinBudgetCount++
		}
	}
	if activeCount > 0 && withinBudgetCount == 0 {
		return &domain.GatewayError{
			StatusCode:    http.StatusTooManyRequests,
			Type:          domain.ErrorTypeBudgetExceeded,
			Code:          "model_budget_exceeded",
			Message:       fmt.Sprintf("All deployments for model %q exceeded configured deployment or provider budget", model),
			RetryAfterSec: 60,
		}
	}
	return nil
}

func (s *Service) checkSyntheticProviderBudget(ctx context.Context, orgID, model string, providerCaps map[string]int64) error {
	if len(providerCaps) == 0 {
		return nil
	}
	provider, _, _ := config.ParseProviderModel(model)
	if provider == "" {
		return nil
	}
	syntheticDep := &domain.Deployment{
		GlobalModelID: model,
		GlobalModel:   &domain.GlobalModel{Provider: provider},
	}
	if !s.deps.DepBudgets.IsWithinBudget(ctx, orgID, syntheticDep, providerCaps) {
		return &domain.GatewayError{
			StatusCode:    http.StatusTooManyRequests,
			Type:          domain.ErrorTypeBudgetExceeded,
			Code:          "model_budget_exceeded",
			Message:       fmt.Sprintf("Provider budget exceeded for model %q", model),
			RetryAfterSec: 60,
		}
	}
	return nil
}

// CheckDynamicUpstream429 rejects requests for keys currently throttled due to
// upstream 429 rate-limit signals.
func (s *Service) CheckDynamicUpstream429(ctx context.Context, id *domain.IdentityContext) error {
	if s == nil || s.deps.Limiter == nil || !s.config().DynamicOnUpstream429 || id == nil || id.VirtualKeyID == "" {
		return nil
	}
	if sec, throttled := s.deps.Limiter.CheckUpstream429Throttle(ctx, id.OrgID, id.VirtualKeyID); throttled {
		return &domain.GatewayError{
			StatusCode:    http.StatusTooManyRequests,
			Type:          domain.ErrorTypeRateLimit,
			Code:          "upstream_429_dynamic_throttle",
			Message:       "Key temporarily throttled after upstream 429 rate-limit signals",
			RetryAfterSec: sec,
			RateLimitMeta: &domain.RateLimitHeaderMetadata{
				Scope:     "key",
				LimitType: "upstream_429",
				ResetAt:   time.Now().UTC().Add(time.Duration(sec) * time.Second).Format(time.RFC3339),
			},
		}
	}
	return nil
}

// TextBudgetEstimator builds a RequestBudgetEstimator backed by TokenBudgetUpperBound.
func (s *Service) TextBudgetEstimator(model string, budgetInputTokens, requestedOutput int) RequestBudgetEstimator {
	return func(ctx context.Context, orgID string) (int64, bool, error) {
		bound, err := s.TokenBudgetUpperBound(ctx, orgID, model, budgetInputTokens, requestedOutput)
		if err != nil {
			return 0, false, err
		}
		if bound == 0 {
			return 0, true, nil
		}
		return bound, false, nil
	}
}

// AcquireQuotaWithoutThrottle reserves legacy and extended quotas without applying budget-exceeded throttling.
func (s *Service) AcquireQuotaWithoutThrottle(
	ctx context.Context,
	id *domain.IdentityContext,
	model string,
	rateTokens, budgetInputTokens, requestedOutput int,
	requestID string,
) (QuotaSettlementHandle, *domain.RateLimitHeaderMetadata, error) {
	return s.AcquireQuotaUsingEstimator(ctx, id, model, rateTokens, requestedOutput, requestID, s.TextBudgetEstimator(model, budgetInputTokens, requestedOutput))
}

type preparedQuotaReserve struct {
	effID           *domain.IdentityContext
	extDescriptors  []domain.RateLimitDescriptor
	legacyHasBudget bool
	reserve         int64
	settlementID    string
}

// AcquireQuotaUsingEstimator resolves quotas, computes a conservative integer
// micro-dollar reserve, acquires legacy and extended descriptors, starts lease
// renewal, and returns an idempotent QuotaSettlementHandle.
func (s *Service) AcquireQuotaUsingEstimator(
	ctx context.Context,
	id *domain.IdentityContext,
	model string,
	rateTokens, requestedOutput int,
	requestID string,
	estimate RequestBudgetEstimator,
) (QuotaSettlementHandle, *domain.RateLimitHeaderMetadata, error) {
	if s == nil {
		return QuotaSettlementHandle{}, nil, nil
	}
	if err := s.CheckDynamicUpstream429(ctx, id); err != nil {
		return QuotaSettlementHandle{}, nil, err
	}
	prep, err := s.prepareQuotaReserve(ctx, id, model, requestedOutput, requestID, estimate)
	if err != nil {
		return QuotaSettlementHandle{}, nil, err
	}
	if s.deps.Limiter == nil {
		return QuotaSettlementHandle{}, nil, nil
	}
	legacyRawRel, descRel, meta, err := s.acquireLegacyAndExtendedQuotas(ctx, prep, rateTokens, requestedOutput, requestID)
	if err != nil {
		return QuotaSettlementHandle{}, nil, err
	}
	handle := s.buildQuotaSettlementHandle(ctx, prep, requestID, legacyRawRel, descRel)
	return handle, meta, nil
}

func (s *Service) prepareQuotaReserve(
	ctx context.Context,
	id *domain.IdentityContext,
	model string,
	requestedOutput int,
	requestID string,
	estimate RequestBudgetEstimator,
) (preparedQuotaReserve, error) {
	now := s.nowUTC()
	effID := ApplyEffectiveTempBudgets(id, now)
	extDescriptors, descErr := s.BuildExtendedQuotaDescriptors(ctx, effID, model, now)
	if descErr != nil {
		return preparedQuotaReserve{}, DescriptorLookupError(descErr)
	}

	legacyHasBudget := HasLegacyBudget(effID)
	needsBudget := legacyHasBudget || DescriptorsHaveBudget(extDescriptors)

	var reserve int64
	if needsBudget {
		var stripped bool
		var err error
		reserve, stripped, err = s.evaluateQuotaReserve(ctx, effID, estimate)
		if err != nil {
			return preparedQuotaReserve{}, err
		}
		if stripped {
			effID = finops.WithoutBudgetLimits(effID)
			extDescriptors = finops.WithoutDescriptorBudgets(extDescriptors)
			legacyHasBudget = false
			needsBudget = false
		}
	}

	settlementID := bindQuotaSettlementState(ctx, requestID, requestedOutput, reserve, needsBudget)
	return preparedQuotaReserve{
		effID:           effID,
		extDescriptors:  extDescriptors,
		legacyHasBudget: legacyHasBudget,
		reserve:         reserve,
		settlementID:    settlementID,
	}, nil
}

func (s *Service) evaluateQuotaReserve(
	ctx context.Context,
	effID *domain.IdentityContext,
	estimate RequestBudgetEstimator,
) (int64, bool, error) {
	if s.deps.Stats != nil {
		s.deps.Stats.BudgetedChecks.Add(1)
	}
	orgID := ""
	if effID != nil {
		orgID = effID.OrgID
	}
	reserve, attestedZeroCost, err := estimate(ctx, orgID)
	if err != nil {
		return 0, false, RequestBudgetEstimateError(err)
	}
	if reserve > 0 {
		return reserve, false, nil
	}
	if attestedZeroCost {
		if !s.ZeroCostAdmissionAllowed() {
			return 0, false, RequestBudgetEstimateError(nil)
		}
		return 0, true, nil
	}
	if s.ZeroCostAdmissionAllowed() {
		return finops.A2ADefaultReserveMicros(), false, nil
	}
	return 0, false, RequestBudgetEstimateError(nil)
}

func bindQuotaSettlementState(ctx context.Context, requestID string, requestedOutput int, reserve int64, needsBudget bool) string {
	qState := RequestQuotaStateFromContext(ctx)
	if !needsBudget {
		if qState != nil {
			qState.SettlementRequestID = requestID
			qState.MaxOutputTokens = requestedOutput
		}
		return ""
	}
	if qState == nil {
		return requestID
	}
	if qState.SettlementID == "" || qState.SettlementRequestID != requestID {
		qState.SettlementID = uuid.NewString()
	}
	qState.SettlementRequestID = requestID
	qState.MaxOutputTokens = requestedOutput
	qState.PrimaryReserveMicros = reserve
	return qState.SettlementID
}

func (s *Service) acquireLegacyAndExtendedQuotas(
	ctx context.Context,
	prep preparedQuotaReserve,
	rateTokens, requestedOutput int,
	requestID string,
) (func(int, int64), func(int, int, int64), *domain.RateLimitHeaderMetadata, error) {
	var legacyRawRel func(actualTokens int, overrideCostMicros int64)
	var legacyRollback func()
	var meta *domain.RateLimitHeaderMetadata
	var err error

	if prep.legacyHasBudget {
		legacyRawRel, legacyRollback, meta, err = s.deps.Limiter.AcquireWithBudgetAndSettlementIDWithMeta(
			ctx, prep.effID, rateTokens, prep.reserve, requestID, prep.settlementID,
		)
	} else {
		var rel func(int)
		rel, legacyRollback, meta, err = s.deps.Limiter.AcquireWithRollbackWithMeta(ctx, prep.effID, rateTokens)
		if err == nil {
			legacyRawRel = func(actualTokens int, _ int64) { rel(actualTokens) }
		}
	}
	if err != nil {
		return nil, nil, nil, err
	}

	if len(prep.extDescriptors) == 0 {
		return legacyRawRel, nil, meta, nil
	}
	orgID := ""
	if prep.effID != nil {
		orgID = prep.effID.OrgID
	}
	descRel, descMeta, err := s.ReserveExtendedQuotaWithMeta(
		ctx, orgID, requestID, max(0, rateTokens), max(0, requestedOutput), prep.reserve, prep.extDescriptors,
	)
	if err != nil {
		if legacyRollback != nil {
			legacyRollback()
		}
		return nil, nil, nil, err
	}
	return legacyRawRel, descRel, ratelimit.MergeRateLimitMetadata(meta, descMeta), nil
}

func (s *Service) buildQuotaSettlementHandle(
	ctx context.Context,
	prep preparedQuotaReserve,
	requestID string,
	legacyRawRel func(int, int64),
	descRel func(int, int, int64),
) QuotaSettlementHandle {
	stopRenewer := s.StartReservationLeaseRenewerWithDescriptors(ctx, prep.effID, prep.extDescriptors, requestID)
	var legacyRel func(actualTokens int, overrideCostMicros int64)
	if prep.legacyHasBudget {
		legacyRel = s.WrapBudgetReleaseWithRenewerAndSettlement(prep.effID, requestID, prep.settlementID, stopRenewer, legacyRawRel)
	} else {
		var legacyOnce sync.Once
		legacyRel = func(actualTokens int, _ int64) {
			legacyOnce.Do(func() {
				stopRenewer()
				legacyRawRel(actualTokens, 0)
			})
		}
	}

	var once sync.Once
	cancel := func() {
		once.Do(func() {
			stopRenewer()
			if legacyRel != nil {
				legacyRel(-1, -1)
			}
			if descRel != nil {
				descRel(-1, -1, -1)
			}
		})
	}
	reconcile := func(actualInput, actualOutput int, overrideCostMicros int64) {
		once.Do(func() {
			stopRenewer()
			s.reconcileQuotaUsage(ctx, prep, legacyRel, descRel, actualInput, actualOutput, overrideCostMicros)
		})
	}
	return QuotaSettlementHandle{reconcile: reconcile, cancel: cancel}
}

func sanitizeReconciledTokenUsage(actualInput, actualOutput int) (domain.TokenUsage, bool) {
	var expectedTotal int
	if actualInput >= 0 && actualOutput >= 0 {
		sum := int64(actualInput) + int64(actualOutput)
		if sum <= domain.MaxSafeTokenCount {
			expectedTotal = int(sum)
		}
	}
	return domain.SanitizeTokenUsage(&domain.TokenUsage{
		PromptTokens:     actualInput,
		CompletionTokens: actualOutput,
		TotalTokens:      expectedTotal,
	})
}

func (s *Service) reconcileQuotaUsage(
	ctx context.Context,
	prep preparedQuotaReserve,
	legacyRel func(int, int64),
	descRel func(int, int, int64),
	actualInput, actualOutput int,
	overrideCostMicros int64,
) {
	usage, anomaly := sanitizeReconciledTokenUsage(actualInput, actualOutput)
	if anomaly {
		logger.WarnContext(ctx, "sanitized anomalous upstream token usage before quota reconciliation",
			"component", "finops",
			"prompt_tokens", actualInput,
			"completion_tokens", actualOutput,
		)
	}
	actualInput, actualOutput = usage.PromptTokens, usage.CompletionTokens
	overrideCostMicros, _ = domain.SanitizeCostMicros(overrideCostMicros)
	totalTokens := actualInput + actualOutput

	if legacyRel != nil {
		legacyCost := overrideCostMicros
		if s.deps.SpendWorker != nil && overrideCostMicros >= 0 && prep.settlementID == "" {
			legacyCost = -2
		}
		legacyRel(totalTokens, legacyCost)
	}
	if descRel != nil {
		descRel(actualInput, actualOutput, overrideCostMicros)
	}
	if s.deps.SpendWorker == nil && overrideCostMicros > 0 {
		s.IncrementBudgetWindowSpendBestEffort(ctx, prep.effID, overrideCostMicros)
	}
}

// AcquireQuotaWithThrottle acquires text quotas, falling back to throttled RPM/TPM
// admission when a budget-exceeded scope permits throttling.
func (s *Service) AcquireQuotaWithThrottle(
	ctx context.Context,
	id *domain.IdentityContext,
	model string,
	rateTokens, budgetInputTokens, requestedOutput int,
	requestID string,
) (QuotaSettlementHandle, *domain.RateLimitHeaderMetadata, bool, error) {
	return s.AcquireQuotaWithThrottleUsingEstimator(ctx, id, model, rateTokens, requestedOutput, requestID, s.TextBudgetEstimator(model, budgetInputTokens, requestedOutput))
}

// AcquireQuotaWithThrottleUsingEstimator retries quota admission with scope
// budget throttling up to 5 scopes.
func (s *Service) AcquireQuotaWithThrottleUsingEstimator(
	ctx context.Context,
	id *domain.IdentityContext,
	model string,
	rateTokens, requestedOutput int,
	requestID string,
	estimate RequestBudgetEstimator,
) (QuotaSettlementHandle, *domain.RateLimitHeaderMetadata, bool, error) {
	pct := s.budgetExceededThrottlePct()
	currID := ApplyEffectiveTempBudgets(id, s.nowUTC())
	throttled := false

	for range 5 {
		effID, applied := finops.ApplyBudgetThrottle(currID, pct)
		if applied {
			throttled = true
		}
		handle, meta, err := s.AcquireQuotaUsingEstimator(ctx, effID, model, rateTokens, requestedOutput, requestID, estimate)
		if err == nil {
			return handle, meta, throttled, nil
		}
		nextID, canThrottle := MarkScopeBudgetExhausted(currID, err)
		if !canThrottle {
			return QuotaSettlementHandle{}, nil, throttled, err
		}
		currID = nextID
	}
	return QuotaSettlementHandle{}, nil, throttled, &domain.GatewayError{
		StatusCode: http.StatusTooManyRequests,
		Type:       domain.ErrorTypeBudgetExceeded,
		Code:       "budget_exceeded",
		Message:    "Configured budget exceeded across multiple scopes",
	}
}

// DescriptorLookupError wraps non-GatewayError descriptor lookup errors in a 503.
func DescriptorLookupError(err error) error {
	if gwErr, ok := errors.AsType[*domain.GatewayError](err); ok {
		return gwErr
	}
	return &domain.GatewayError{
		StatusCode:    http.StatusServiceUnavailable,
		Type:          domain.ErrorTypeRateLimit,
		Code:          "quota_policy_unavailable",
		Message:       "Unable to evaluate configured quota policies",
		RetryAfterSec: 5,
	}
}

// ModalityResponseStatus maps a modality admission error to an HTTP status code.
func ModalityResponseStatus(err error) int {
	if err == nil {
		return http.StatusOK
	}
	if gwErr, ok := errors.AsType[*domain.GatewayError](err); ok {
		return gwErr.StatusCode
	}
	return http.StatusInternalServerError
}

// RequestBudgetEstimateError translates budget estimation failures into fail-closed GatewayErrors.
func RequestBudgetEstimateError(err error) error {
	if errors.Is(err, ErrBudgetPricingUnverified) {
		return &domain.GatewayError{
			StatusCode: http.StatusForbidden,
			Type:       domain.ErrorTypeBudgetExceeded,
			Code:       "pricing_unknown_budget_restricted",
			Message:    "Budgeted requests require known model pricing",
		}
	}
	if errors.Is(err, ErrModalityPricingMissing) {
		return &domain.GatewayError{
			StatusCode: http.StatusServiceUnavailable,
			Type:       domain.ErrorTypeBudgetExceeded,
			Code:       "modality_pricing_missing",
			Message:    err.Error(),
		}
	}
	return &domain.GatewayError{
		StatusCode: http.StatusServiceUnavailable,
		Type:       domain.ErrorTypeBudgetExceeded,
		Code:       ErrCodeBudgetEstimateUnavailable,
		Message:    "A safe upper-bound cost could not be calculated before dispatch",
	}
}

// FailureObservation converts an admission error into a metrics observation.
func FailureObservation(err error) observability.RequestObservation {
	statusCode := http.StatusTooManyRequests
	if gatewayErr, ok := errors.AsType[*domain.GatewayError](err); ok && gatewayErr.StatusCode >= http.StatusBadRequest {
		statusCode = gatewayErr.StatusCode
	}
	return observability.RequestObservation{
		StatusCode:  statusCode,
		RateLimited: statusCode == http.StatusTooManyRequests,
	}
}

// ReserveExtendedQuota acquires extended rate-limit/budget descriptors and
// shares a settlement ID with rolling spend history when needed.
func (s *Service) ReserveExtendedQuota(
	ctx context.Context,
	orgID, requestID string,
	input, output int,
	reserve int64,
	descriptors []domain.RateLimitDescriptor,
) (func(int, int, int64), error) {
	rel, _, err := s.ReserveExtendedQuotaWithMeta(ctx, orgID, requestID, input, output, reserve, descriptors)
	return rel, err
}

// ReserveExtendedQuotaWithMeta shares an event ID between rolling spend
// settlement and the durable outbox while returning tightest-scope metadata.
func (s *Service) ReserveExtendedQuotaWithMeta(
	ctx context.Context,
	orgID, requestID string,
	input, output int,
	reserve int64,
	descriptors []domain.RateLimitDescriptor,
) (func(int, int, int64), *domain.RateLimitHeaderMetadata, error) {
	state := RequestQuotaStateFromContext(ctx)
	var settlementID string
	if state != nil {
		for _, d := range descriptors {
			if d.WindowType == domain.BudgetWindowRolling24h && d.MaxBudgetMicros > 0 {
				if state.SettlementID != "" && state.SettlementRequestID == requestID {
					settlementID = state.SettlementID
				} else {
					settlementID = uuid.NewString()
				}
				break
			}
		}
	}
	release, meta, err := s.deps.Limiter.AcquireDescriptorsWithSettlementIDAndMeta(
		ctx, orgID, requestID, settlementID, input, output, reserve, descriptors,
	)
	if err == nil && settlementID != "" {
		state.SettlementID = settlementID
		state.SettlementRequestID = requestID
	}
	if err != nil || settlementID == "" {
		return release, meta, err
	}
	return func(input, output int, cost int64) {
		if cost >= 0 {
			state.SettlementAt = s.nowUTC()
		}
		release(input, output, cost)
	}, meta, nil
}

// AcquireModalityQuotaWithThrottle reserves quotas for non-text modalities using estimator.
func (s *Service) AcquireModalityQuotaWithThrottle(
	ctx context.Context,
	id *domain.IdentityContext,
	model string,
	rateTokens int,
	requestID string,
	estimator func(*domain.GlobalModel) (int64, bool),
) (func(int, int64), *domain.RateLimitHeaderMetadata, bool, error) {
	estimate := func(ctx context.Context, orgID string) (int64, bool, error) {
		if estimator == nil {
			return 0, false, errors.New("no safe upper-bound estimator for this modality")
		}
		gm, sawUnverified, err := s.ResolveMatchedVerifiedModel(ctx, orgID, model)
		if err != nil || gm == nil {
			if sawUnverified {
				return 0, false, ErrBudgetPricingUnverified
			}
			return 0, false, errors.New("verified model pricing unavailable")
		}
		reserve, ok := estimator(gm)
		if !ok {
			return 0, false, fmt.Errorf("%w: model %q lacks verified modality pricing (configure via POST /admin/v1/catalogue/pricing)", ErrModalityPricingMissing, model)
		}
		if reserve == 0 && finops.IsAttestedZeroCost(gm) && s.ZeroCostAdmissionAllowed() {
			return 0, true, nil
		}
		return max(1, reserve), false, nil
	}
	handle, meta, throttled, err := s.AcquireQuotaWithThrottleUsingEstimator(ctx, id, model, rateTokens, 0, requestID, estimate)
	if err != nil {
		return nil, meta, throttled, err
	}
	return func(tokens int, cost int64) { handle.Reconcile(tokens, 0, cost) }, meta, throttled, nil
}

// AcquireModalityBudget reserves quotas for a non-text modality without writing HTTP headers.
func (s *Service) AcquireModalityBudget(
	ctx context.Context,
	id *domain.IdentityContext,
	model string,
	rateTokens int,
	requestID string,
	estimator func(*domain.GlobalModel) (int64, bool),
) (func(int, int64), error) {
	release, _, _, err := s.AcquireModalityQuotaWithThrottle(ctx, id, model, rateTokens, requestID, estimator)
	return release, err
}

// AcquireModalityBudgetWithHeaders reserves modality quotas and writes rate-limit/throttle headers.
func (s *Service) AcquireModalityBudgetWithHeaders(
	ctx context.Context,
	w http.ResponseWriter,
	id *domain.IdentityContext,
	model string,
	rateTokens int,
	requestID string,
	estimator func(*domain.GlobalModel) (int64, bool),
) (func(int, int64), error) {
	release, meta, throttled, err := s.AcquireModalityQuotaWithThrottle(ctx, id, model, rateTokens, requestID, estimator)
	if err != nil {
		return nil, err
	}
	ApplyBudgetPolicyHeaders(w, model, BudgetPolicyAcquisition{
		RateLimitMeta: meta,
		Throttled:     throttled,
	})
	return release, nil
}

// AcquireRequestQuotaWithBound acquires text quotas and returns a token-only reconciler.
func (s *Service) AcquireRequestQuotaWithBound(
	ctx context.Context,
	id *domain.IdentityContext,
	model string,
	rateTokens, budgetInputTokens, requestedOutput int,
	requestID string,
) (func(int), error) {
	releaseWithCost, err := s.AcquireRequestQuotaWithCost(ctx, id, model, rateTokens, budgetInputTokens, requestedOutput, requestID)
	if err != nil {
		return nil, err
	}
	return func(tokens int) {
		releaseWithCost(tokens, -2)
	}, nil
}

// AcquireRequestQuotaWithCost acquires text quotas and returns a (tokens, costMicros) reconciler.
func (s *Service) AcquireRequestQuotaWithCost(
	ctx context.Context,
	id *domain.IdentityContext,
	model string,
	rateTokens, budgetInputTokens, requestedOutput int,
	requestID string,
) (func(actualTokens int, overrideCostMicros int64), error) {
	handle, _, _, err := s.AcquireQuotaWithThrottle(ctx, id, model, rateTokens, budgetInputTokens, requestedOutput, requestID)
	if err != nil {
		return nil, err
	}
	return LegacyReleaseFromUsage(handle), nil
}

// AcquireRequestQuotaWithUsage acquires text quotas and returns split Reconcile/Cancel callbacks.
func (s *Service) AcquireRequestQuotaWithUsage(
	ctx context.Context,
	id *domain.IdentityContext,
	model string,
	rateTokens, budgetInputTokens, requestedOutput int,
	requestID string,
) (func(actualInput, actualOutput int, overrideCostMicros int64), func(), error) {
	handle, _, _, err := s.AcquireQuotaWithThrottle(ctx, id, model, rateTokens, budgetInputTokens, requestedOutput, requestID)
	if err != nil {
		return nil, nil, err
	}
	return handle.Reconcile, handle.Cancel, nil
}

// AcquireQuotaWithBudgetPolicy enforces deployment budgets, budget fallback
// model selection, and budget-exceeded throttling in priority order.
func (s *Service) AcquireQuotaWithBudgetPolicy(
	ctx context.Context,
	id *domain.IdentityContext,
	requestedModel string,
	rateTokens, budgetInputTokens, requestedOutput int,
	requestID string,
) (BudgetPolicyAcquisition, error) {
	if HasBudgetFallbacksForModel(id, requestedModel) {
		acq, handled, err := s.tryAcquireWithBudgetFallbacks(ctx, id, requestedModel, rateTokens, budgetInputTokens, requestedOutput, requestID)
		if handled {
			return acq, err
		}
	}

	handle, meta, throttled, err := s.AcquireQuotaWithThrottle(ctx, id, requestedModel, rateTokens, budgetInputTokens, requestedOutput, requestID)
	if err != nil {
		return BudgetPolicyAcquisition{}, err
	}
	return BudgetPolicyAcquisition{
		EffectiveModel: requestedModel,
		ReleaseQuota:   LegacyReleaseFromUsage(handle),
		ReleaseUsage:   handle.Reconcile,
		CancelQuota:    handle.Cancel,
		RateLimitMeta:  meta,
		Throttled:      throttled,
	}, nil
}

func (s *Service) tryAcquireWithBudgetFallbacks(
	ctx context.Context,
	id *domain.IdentityContext,
	requestedModel string,
	rateTokens, budgetInputTokens, requestedOutput int,
	requestID string,
) (BudgetPolicyAcquisition, bool, error) {
	orgID := ""
	if id != nil {
		orgID = id.OrgID
	}
	if depErr := s.CheckModelDeploymentBudget(ctx, orgID, requestedModel); depErr == nil {
		handle, meta, err := s.AcquireQuotaWithoutThrottle(ctx, id, requestedModel, rateTokens, budgetInputTokens, requestedOutput, requestID)
		if err == nil {
			return BudgetPolicyAcquisition{
				EffectiveModel: requestedModel,
				ReleaseQuota:   LegacyReleaseFromUsage(handle),
				ReleaseUsage:   handle.Reconcile,
				CancelQuota:    handle.Cancel,
				RateLimitMeta:  meta,
			}, true, nil
		}
		if !IsBudgetRejectionError(err) {
			return BudgetPolicyAcquisition{}, true, err
		}
	}

	var winningHandle QuotaSettlementHandle
	var winningMeta *domain.RateLimitHeaderMetadata
	fbModel, ok := finops.ResolveBudgetFallbackModel(ctx, id, requestedModel, func(checkCtx context.Context, candidate string) error {
		if s.deps.RBAC != nil {
			if err := s.deps.RBAC.AuthorizeRequestedModel(checkCtx, id, candidate); err != nil {
				return err
			}
		}
		if err := s.CheckModelDeploymentBudget(checkCtx, orgID, candidate); err != nil {
			return err
		}
		h, m, err := s.AcquireQuotaWithoutThrottle(checkCtx, id, candidate, rateTokens, budgetInputTokens, requestedOutput, requestID)
		if err != nil {
			return err
		}
		winningHandle = h
		winningMeta = m
		return nil
	})
	if !ok {
		return BudgetPolicyAcquisition{}, false, nil
	}
	return BudgetPolicyAcquisition{
		EffectiveModel:  fbModel,
		ReleaseQuota:    LegacyReleaseFromUsage(winningHandle),
		ReleaseUsage:    winningHandle.Reconcile,
		CancelQuota:     winningHandle.Cancel,
		RateLimitMeta:   winningMeta,
		FallbackApplied: true,
	}, true, nil
}
