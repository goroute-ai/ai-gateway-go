package server

import (
	"context"
	"net/http"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/admission"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/observability"
	"github.com/goroute-ai/ai-gateway-go/internal/router"
)

// Type and sentinel aliases re-exported within package server for thin handler wiring.
type (
	budgetLookupStats        = admission.BudgetLookupStats
	budgetPolicyAcquisition  = admission.BudgetPolicyAcquisition
	quotaSettlementHandle    = admission.QuotaSettlementHandle
	requestQuotaState        = admission.RequestQuotaState
	postDispatchSettlement   = admission.PostDispatchSettlement
	streamAccountingTracker  = admission.StreamAccountingTracker
	additionalBillableTotals = admission.AdditionalBillableTotals
	requestBudgetEstimator   = admission.RequestBudgetEstimator
	routingTagCollector      = admission.RoutingTagCollector

	// ProtocolAdmission provides transport-neutral Data Plane admission shared by
	// HTTP and native gRPC protocol endpoints.
	ProtocolAdmission = admission.ProtocolAdmission
)

const (
	errCodeSpendPersistenceUnavailable = admission.ErrCodeSpendPersistenceUnavailable
	errMsgSpendPersistenceUnavailable  = admission.ErrMsgSpendPersistenceUnavailable
	maxRoutingTags                     = admission.MaxRoutingTags
	maxRoutingTagBytes                 = admission.MaxRoutingTagBytes
)

var errBudgetPricingUnverified = admission.ErrBudgetPricingUnverified

func (s *GatewayServer) admissionConfig() admission.Config {
	if s == nil || s.cfg == nil {
		return admission.Config{A2AEnabled: true}
	}
	return admission.Config{
		AttestedZeroCostAdmission:          s.cfg.FinOps.AttestedZeroCostAdmission,
		BudgetExceededThrottlePct:          s.cfg.FinOps.BudgetExceededThrottlePct,
		ProviderBudgets:                    s.cfg.Router.ProviderBudgets,
		DynamicOnUpstream429:               s.cfg.RateLimit.DynamicOnUpstream429,
		DefaultAgentSessionMaxIterations:   s.cfg.RateLimit.DefaultAgentSessionMaxIterations,
		DefaultAgentSessionMaxBudgetMicros: s.cfg.RateLimit.DefaultAgentSessionMaxBudgetMicros,
		DefaultAgentSessionTTLSec:          s.cfg.RateLimit.DefaultAgentSessionTTLSec,
		A2AEnabled:                         s.cfg.A2A.Enabled,
	}
}

func (s *GatewayServer) newAdmissionService() *admission.Service {
	return admission.NewService(admission.Dependencies{
		Store:        s.repo,
		Capabilities: s.capabilities,
		Limiter:      s.limiter,
		RBAC:         s.rbac,
		AuthSvc:      s.authSvc,
		DepBudgets:   s.depBudgets,
		SpendWorker:  s.spendWorker,
		Collector:    s.collector,
		Stats:        s.budgetStats,
		ConfigFunc:   s.admissionConfig,
		NowFunc:      s.nowUTC,
		IsVirtualPreRouterAlias: func(model string) bool {
			if s == nil || s.intelligentRouter == nil {
				return false
			}
			reg := s.intelligentRouter.PreRouters()
			return reg != nil && reg.IsVirtualAlias(model)
		},
		HasCustomAuthorizer: func() bool {
			return s != nil && s.customAuthorizer != nil
		},
		EvaluateCustomAuthorizer: s.evaluateCustomAuthorizer,
		EnrichSpendEvent:         s.enrichSpendEvent,
	})
}

func (s *GatewayServer) admissionService() *admission.Service {
	if s == nil {
		return nil
	}
	s.admissionOnce.Do(func() {
		if s.admissionSvc == nil {
			s.admissionSvc = s.newAdmissionService()
		}
	})
	return s.admissionSvc
}

// ProtocolAdmission returns the server's transport-neutral protocol admission service.
func (s *GatewayServer) ProtocolAdmission() *ProtocolAdmission {
	if s == nil {
		return nil
	}
	return s.admissionService().ProtocolAdmission()
}

// Thin package-level helpers delegating to internal/admission.

func identityHasBudget(id *domain.IdentityContext) bool {
	return admission.IdentityHasBudget(id)
}

func rejectBudgetedUnsupported(w http.ResponseWriter, id *domain.IdentityContext, stats ...*budgetLookupStats) bool {
	return admission.RejectBudgetedUnsupported(w, id, stats...)
}

func descriptorsHaveBudget(descriptors []domain.RateLimitDescriptor) bool {
	return admission.DescriptorsHaveBudget(descriptors)
}

func hasLegacyBudget(id *domain.IdentityContext) bool {
	return admission.HasLegacyBudget(id)
}

func applyBudgetPolicyHeaders(w http.ResponseWriter, originalModel string, acq budgetPolicyAcquisition) {
	admission.ApplyBudgetPolicyHeaders(w, originalModel, acq)
}

func descriptorLookupError(err error) error {
	return admission.DescriptorLookupError(err)
}

func modalityResponseStatus(err error) int {
	return admission.ModalityResponseStatus(err)
}

func requestBudgetEstimateError(err error) error {
	return admission.RequestBudgetEstimateError(err)
}

func admissionFailureObservation(err error) observability.RequestObservation {
	return admission.FailureObservation(err)
}

func normalizeAndDeduplicateTags(tags []string) ([]string, *domain.GatewayError) {
	return admission.NormalizeAndDeduplicateTags(tags)
}

func newRoutingTagCollector(initial []string) *routingTagCollector {
	return admission.NewRoutingTagCollector(initial)
}

func withRequestQuotaState(
	ctx context.Context,
	r *http.Request,
	id *domain.IdentityContext,
	bodyUser string,
	bodyMetadata map[string]string,
	ext *domain.GoRouteExtensions,
) (context.Context, *requestQuotaState, error) {
	return admission.WithRequestQuotaState(ctx, r, id, bodyUser, bodyMetadata, ext)
}

func requestQuotaStateFromContext(ctx context.Context) *requestQuotaState {
	return admission.RequestQuotaStateFromContext(ctx)
}

func enrichSpendEventFromContext(ctx context.Context, ev domain.SpendEvent) domain.SpendEvent {
	return admission.EnrichSpendEventFromContext(ctx, ev)
}

func aggregateAdditionalBillableAttempts(meta *router.ExecutionMeta) additionalBillableTotals {
	return admission.AggregateAdditionalBillableAttempts(meta)
}

func streamRecoveryEventID(session *domain.StreamAccountingSession) string {
	return admission.StreamRecoveryEventID(session)
}

func streamAccountingStatusCode(ctx context.Context, err error) int {
	return admission.StreamAccountingStatusCode(ctx, err)
}

func applyEffectiveTempBudgets(id *domain.IdentityContext, now time.Time) *domain.IdentityContext {
	return admission.ApplyEffectiveTempBudgets(id, now)
}

// Thin GatewayServer delegates forwarding to s.admissionService().

func (s *GatewayServer) clearAliasBudgetCache() {
	if s == nil {
		return
	}
	if s.admissionSvc != nil {
		s.admissionSvc.ClearAliasBudgetCache()
	}
}

func (s *GatewayServer) budgetModelCandidates(ctx context.Context, provider domain.ProviderType, model string) ([]*domain.GlobalModel, error) {
	return s.admissionService().BudgetModelCandidates(ctx, provider, model)
}

func (s *GatewayServer) zeroCostAdmissionAllowed() bool {
	return s.admissionService().ZeroCostAdmissionAllowed()
}

func (s *GatewayServer) tokenBudgetUpperBound(ctx context.Context, orgID, model string, inputTokens, requestedOutput int) (int64, error) {
	return s.admissionService().TokenBudgetUpperBound(ctx, orgID, model, inputTokens, requestedOutput)
}

func (s *GatewayServer) resolveMatchedVerifiedModel(ctx context.Context, orgID, model string) (*domain.GlobalModel, bool, error) {
	return s.admissionService().ResolveMatchedVerifiedModel(ctx, orgID, model)
}

func (s *GatewayServer) buildExtendedQuotaDescriptors(ctx context.Context, effID *domain.IdentityContext, model string, now time.Time) ([]domain.RateLimitDescriptor, error) {
	return s.admissionService().BuildExtendedQuotaDescriptors(ctx, effID, model, now)
}

func (s *GatewayServer) requestHasBudget(ctx context.Context, id *domain.IdentityContext, model string) bool {
	return s.admissionService().RequestHasBudget(ctx, id, model)
}

func (s *GatewayServer) startReservationLeaseRenewer(ctx context.Context, id *domain.IdentityContext, requestID string) func() {
	return s.admissionService().StartReservationLeaseRenewer(ctx, id, requestID)
}

func (s *GatewayServer) startReservationLeaseRenewerWithDescriptors(ctx context.Context, id *domain.IdentityContext, descriptors []domain.RateLimitDescriptor, requestID string) func() {
	return s.admissionService().StartReservationLeaseRenewerWithDescriptors(ctx, id, descriptors, requestID)
}

func (s *GatewayServer) wrapBudgetRelease(ctx context.Context, id *domain.IdentityContext, requestID string, release func(int, int64)) func(actualTokens int, overrideCostMicros int64) {
	return s.admissionService().WrapBudgetRelease(ctx, id, requestID, release)
}

func (s *GatewayServer) reserveExtendedQuota(ctx context.Context, orgID, requestID string, input, output int, reserve int64, descriptors []domain.RateLimitDescriptor) (func(int, int, int64), error) {
	return s.admissionService().ReserveExtendedQuota(ctx, orgID, requestID, input, output, reserve, descriptors)
}

func (s *GatewayServer) acquireModalityBudget(ctx context.Context, id *domain.IdentityContext, model string, rateTokens int, requestID string, estimator func(*domain.GlobalModel) (int64, bool)) (func(int, int64), error) {
	return s.admissionService().AcquireModalityBudget(ctx, id, model, rateTokens, requestID, estimator)
}

func (s *GatewayServer) acquireModalityBudgetWithHeaders(ctx context.Context, w http.ResponseWriter, id *domain.IdentityContext, model string, rateTokens int, requestID string, estimator func(*domain.GlobalModel) (int64, bool)) (func(int, int64), error) {
	return s.admissionService().AcquireModalityBudgetWithHeaders(ctx, w, id, model, rateTokens, requestID, estimator)
}

func (s *GatewayServer) acquireRequestQuotaWithBound(ctx context.Context, id *domain.IdentityContext, model string, rateTokens, budgetInputTokens, requestedOutput int, requestID string) (func(int), error) {
	return s.admissionService().AcquireRequestQuotaWithBound(ctx, id, model, rateTokens, budgetInputTokens, requestedOutput, requestID)
}

func (s *GatewayServer) acquireRequestQuotaWithCost(ctx context.Context, id *domain.IdentityContext, model string, rateTokens, budgetInputTokens, requestedOutput int, requestID string) (func(actualTokens int, overrideCostMicros int64), error) {
	return s.admissionService().AcquireRequestQuotaWithCost(ctx, id, model, rateTokens, budgetInputTokens, requestedOutput, requestID)
}

func (s *GatewayServer) acquireRequestQuotaWithUsage(ctx context.Context, id *domain.IdentityContext, model string, rateTokens, budgetInputTokens, requestedOutput int, requestID string) (func(actualInput, actualOutput int, overrideCostMicros int64), func(), error) {
	return s.admissionService().AcquireRequestQuotaWithUsage(ctx, id, model, rateTokens, budgetInputTokens, requestedOutput, requestID)
}

func (s *GatewayServer) acquireQuotaUsingEstimator(ctx context.Context, id *domain.IdentityContext, model string, rateTokens, requestedOutput int, requestID string, estimate requestBudgetEstimator) (quotaSettlementHandle, *domain.RateLimitHeaderMetadata, error) {
	return s.admissionService().AcquireQuotaUsingEstimator(ctx, id, model, rateTokens, requestedOutput, requestID, estimate)
}

func (s *GatewayServer) acquireQuotaWithThrottle(ctx context.Context, id *domain.IdentityContext, model string, rateTokens, budgetInputTokens, requestedOutput int, requestID string) (quotaSettlementHandle, *domain.RateLimitHeaderMetadata, bool, error) {
	return s.admissionService().AcquireQuotaWithThrottle(ctx, id, model, rateTokens, budgetInputTokens, requestedOutput, requestID)
}

func (s *GatewayServer) acquireQuotaWithBudgetPolicy(ctx context.Context, id *domain.IdentityContext, requestedModel string, rateTokens, budgetInputTokens, requestedOutput int, requestID string) (budgetPolicyAcquisition, error) {
	return s.admissionService().AcquireQuotaWithBudgetPolicy(ctx, id, requestedModel, rateTokens, budgetInputTokens, requestedOutput, requestID)
}

func (s *GatewayServer) settleQuotaOnReturn(p *postDispatchSettlement) {
	s.admissionService().SettleQuotaOnReturn(p)
}

func (s *GatewayServer) recordStreamSettlement(ctx context.Context, settlement domain.StreamSettlement, ev domain.SpendEvent) error {
	return s.admissionService().RecordStreamSettlement(ctx, settlement, ev)
}

func (s *GatewayServer) requireStreamAccounting(ctx context.Context, idCtx *domain.IdentityContext, requestID, endpoint, model string, estTokens int) (*streamAccountingTracker, error) {
	return s.admissionService().RequireStreamAccounting(ctx, idCtx, requestID, endpoint, model, estTokens)
}

func (s *GatewayServer) streamAccountingRecoveryLoop(ctx context.Context) {
	s.admissionService().StreamAccountingRecoveryLoop(ctx)
}

func (s *GatewayServer) recoverAbandonedStreamAccountingBefore(ctx context.Context, olderThan time.Time) {
	s.admissionService().RecoverAbandonedStreamAccountingBefore(ctx, olderThan)
}

func (s *GatewayServer) persistAdditionalBillableAttempts(ctx context.Context, idCtx *domain.IdentityContext, reqID, traceID, endpoint string, modality domain.ModalityType, requestedModel string, isStream bool, totals additionalBillableTotals) error {
	return s.admissionService().PersistAdditionalBillableAttempts(ctx, idCtx, reqID, traceID, endpoint, modality, requestedModel, isStream, totals)
}

func (s *GatewayServer) recordLateHedgeUsage(ctx context.Context, ev router.LateHedgeUsageEvent) {
	s.admissionService().RecordLateHedgeUsage(ctx, ev)
}
