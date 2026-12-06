package admission

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"math"
	"net/http"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/finops"
	"github.com/goroute-ai/ai-gateway-go/internal/httpx"
	"github.com/goroute-ai/ai-gateway-go/internal/logger"
	"github.com/goroute-ai/ai-gateway-go/internal/router"
)

const (
	defaultReservationLeaseRenewInterval = 15 * time.Minute
	defaultReservationLeaseTTLSec        = 3600
	defaultLeaseRenewCallTimeout         = 5 * time.Second
	aliasBudgetCacheTTL                  = 2 * time.Second
	maxAliasFallbackDepth                = 3

	// ErrCodeBudgetEstimateUnavailable is returned when no safe upper-bound cost can be computed.
	ErrCodeBudgetEstimateUnavailable = "budget_estimate_unavailable"
)

var (
	// ErrBudgetPricingUnverified signals that a budgeted model lacks verified or custom pricing.
	ErrBudgetPricingUnverified = errors.New("budget model pricing is unverified")
	// ErrModalityPricingMissing signals that a modality model lacks configured modality unit pricing.
	ErrModalityPricingMissing = errors.New("modality pricing is missing")
)

// IdentityHasBudget reports whether id carries any legacy or extended identity budget cap.
func IdentityHasBudget(id *domain.IdentityContext) bool {
	return id != nil && (id.KeyMaxBudgetMicros > 0 ||
		id.TeamMaxBudgetMicros > 0 ||
		id.UserMaxBudgetMicros > 0 ||
		id.OrgMaxBudgetMicros > 0 ||
		id.ProjectMaxBudgetMicros > 0 ||
		id.TeamMemberMaxBudgetMicros > 0)
}

// RejectBudgetedUnsupported rejects a budgeted request for a modality that has
// no safe pre-dispatch upper-bound cost estimator.
func RejectBudgetedUnsupported(w http.ResponseWriter, id *domain.IdentityContext, stats ...*BudgetLookupStats) bool {
	if !IdentityHasBudget(id) {
		return false
	}
	if len(stats) > 0 && stats[0] != nil {
		stats[0].BudgetedChecks.Add(1)
	}
	httpx.WriteHTTPError(w, &domain.GatewayError{
		StatusCode: http.StatusServiceUnavailable,
		Type:       domain.ErrorTypeBudgetExceeded,
		Code:       ErrCodeBudgetEstimateUnavailable,
		Message:    "This modality has no safe pre-dispatch upper-bound cost estimator",
	})
	return true
}

// BudgetModelCandidates retrieves catalog model records matching model using
// the indexed lookup capability when available, falling back to a full scan.
func (s *Service) BudgetModelCandidates(ctx context.Context, provider domain.ProviderType, model string) ([]*domain.GlobalModel, error) {
	_, bareModel, _ := config.ParseProviderModel(model)
	if bareModel != "" {
		if indexed := s.capabilities().GlobalModelNameLookup; indexed != nil {
			if s.deps.Stats != nil {
				s.deps.Stats.IndexedLookups.Add(1)
			}
			return indexed.ListGlobalModelsByName(ctx, provider, bareModel)
		}
	}
	if s.deps.Stats != nil {
		s.deps.Stats.CatalogScans.Add(1)
	}
	if s.deps.Store == nil {
		return nil, nil
	}
	return s.deps.Store.ListGlobalModels(ctx)
}

// ZeroCostAdmissionAllowed reports whether attested zero-cost models are
// permitted to bypass monetary budget holds.
func (s *Service) ZeroCostAdmissionAllowed() bool {
	if s == nil {
		return true
	}
	return !strings.EqualFold(strings.TrimSpace(s.config().AttestedZeroCostAdmission), "deny")
}

// MergeMaxTokenModel folds the maximum integer micro-dollar pricing rates and
// output bounds from gm into *dst.
func MergeMaxTokenModel(dst **domain.GlobalModel, gm *domain.GlobalModel) {
	if gm == nil {
		return
	}
	if *dst == nil {
		*dst = &domain.GlobalModel{PricingStatus: domain.PricingStatusVerified}
	}
	mergeModelPricingFields(*dst, gm)
	if (*dst).PricingProvenanceSource == "" && strings.TrimSpace(gm.PricingProvenanceSource) != "" {
		(*dst).PricingProvenanceSource = gm.PricingProvenanceSource
	}
}

func mergeModelPricingFields(dst, gm *domain.GlobalModel) {
	dst.InputCostMicrosPer1M = max(dst.InputCostMicrosPer1M, gm.InputCostMicrosPer1M)
	dst.CachedInputCostMicrosPer1M = max(dst.CachedInputCostMicrosPer1M, gm.CachedInputCostMicrosPer1M)
	dst.CacheWriteCostMicrosPer1M = max(dst.CacheWriteCostMicrosPer1M, gm.CacheWriteCostMicrosPer1M)
	dst.OutputCostMicrosPer1M = max(dst.OutputCostMicrosPer1M, gm.OutputCostMicrosPer1M)
	dst.ReasoningCostMicrosPer1M = max(dst.ReasoningCostMicrosPer1M, gm.ReasoningCostMicrosPer1M)
	dst.ImageCostMicrosBase = max(dst.ImageCostMicrosBase, gm.ImageCostMicrosBase)
	dst.ImageCostMicrosHD = max(dst.ImageCostMicrosHD, gm.ImageCostMicrosHD)
	dst.AudioSTTCostMicrosPerSecond = max(dst.AudioSTTCostMicrosPerSecond, gm.AudioSTTCostMicrosPerSecond)
	dst.AudioTTSCostMicrosPer1KChars = max(dst.AudioTTSCostMicrosPer1KChars, gm.AudioTTSCostMicrosPer1KChars)
	MergeModalityPricing(dst, gm.ModalityPricingJSON)
	dst.MaxOutputTokens = max(dst.MaxOutputTokens, gm.MaxOutputTokens)
}

func (s *Service) currentRoutingRevision() uint64 {
	if s == nil || s.deps.Store == nil {
		return 0
	}
	if rp := s.capabilities().RoutingRevision; rp != nil {
		return rp.RoutingRevision()
	}
	return 0
}

func (s *Service) isVirtualPreRouterAlias(model string) bool {
	trimmed := strings.TrimSpace(model)
	if strings.EqualFold(trimmed, router.VirtualAliasAuto) {
		return true
	}
	if s == nil || s.deps.IsVirtualPreRouterAlias == nil {
		return false
	}
	return s.deps.IsVirtualPreRouterAlias(trimmed)
}

func (s *Service) seedAliasBudgetGroups(ctx context.Context, orgID, alias string) []*domain.ModelGroup {
	if strings.EqualFold(strings.TrimSpace(alias), router.VirtualAliasAuto) {
		var groups []*domain.ModelGroup
		for _, tierAlias := range []string{"fast", "reasoning", "coding"} {
			if mg, err := s.deps.Store.GetModelGroupByAlias(ctx, orgID, tierAlias); err == nil && mg != nil && mg.IsActive {
				groups = append(groups, mg)
			}
		}
		return groups
	}
	if s.isVirtualPreRouterAlias(alias) {
		all, err := s.deps.Store.ListModelGroups(ctx, orgID)
		if err != nil {
			return nil
		}
		var active []*domain.ModelGroup
		for _, mg := range all {
			if mg != nil && mg.IsActive {
				active = append(active, mg)
			}
		}
		return active
	}
	if mg, err := s.deps.Store.GetModelGroupByAlias(ctx, orgID, alias); err == nil && mg != nil {
		return []*domain.ModelGroup{mg}
	}
	return nil
}

type aliasQueueItem struct {
	group *domain.ModelGroup
	depth int
}

// ResolveAliasBudgetModel traverses an org model-group alias and up to
// maxAliasFallbackDepth fallback hops to compute the conservative maximum
// pricing envelope across all reachable non-disabled deployments.
func (s *Service) ResolveAliasBudgetModel(ctx context.Context, orgID, alias string) (*domain.GlobalModel, bool, bool) {
	if s == nil || s.deps.Store == nil || orgID == "" || alias == "" {
		return nil, false, false
	}
	rev := s.currentRoutingRevision()
	now := s.nowUTC()
	cacheKey := orgID + "\x00" + alias

	if model, sawUnverified, found, hit := s.lookupAliasBudgetCache(cacheKey, rev, now); hit {
		return model, sawUnverified, found
	}
	if s.deps.Stats != nil {
		s.deps.Stats.AliasResolutions.Add(1)
	}

	seedGroups := s.seedAliasBudgetGroups(ctx, orgID, alias)
	if len(seedGroups) == 0 {
		return nil, false, false
	}

	match, sawUnverified := s.traverseAliasGroupsForPricing(ctx, orgID, seedGroups)
	s.storeAliasBudgetCache(cacheKey, rev, now, match, sawUnverified)
	return match, sawUnverified, true
}

func (s *Service) lookupAliasBudgetCache(cacheKey string, rev uint64, now time.Time) (*domain.GlobalModel, bool, bool, bool) {
	s.aliasBudgetMu.RLock()
	entry, ok := s.aliasBudgetCache[cacheKey]
	s.aliasBudgetMu.RUnlock()
	if !ok || entry.rev != rev || !now.Before(entry.expiresAt) {
		return nil, false, false, false
	}
	if s.deps.Stats != nil {
		s.deps.Stats.AliasCacheHits.Add(1)
	}
	if entry.model == nil {
		return nil, entry.sawUnverified, entry.found, true
	}
	cp := *entry.model
	return &cp, entry.sawUnverified, entry.found, true
}

func (s *Service) storeAliasBudgetCache(cacheKey string, rev uint64, now time.Time, match *domain.GlobalModel, sawUnverified bool) {
	var stored *domain.GlobalModel
	if match != nil {
		cp := *match
		stored = &cp
	}
	s.aliasBudgetMu.Lock()
	if s.aliasBudgetCache == nil {
		s.aliasBudgetCache = make(map[string]aliasBudgetCacheEntry)
	}
	s.aliasBudgetCache[cacheKey] = aliasBudgetCacheEntry{
		rev:           rev,
		expiresAt:     now.Add(aliasBudgetCacheTTL),
		model:         stored,
		sawUnverified: sawUnverified,
		found:         true,
	}
	s.aliasBudgetMu.Unlock()
}

func (s *Service) traverseAliasGroupsForPricing(ctx context.Context, orgID string, seedGroups []*domain.ModelGroup) (*domain.GlobalModel, bool) {
	visited := make(map[string]struct{}, len(seedGroups))
	queue := make([]aliasQueueItem, 0, len(seedGroups))
	for _, g := range seedGroups {
		if g == nil || g.ID == "" {
			continue
		}
		if _, seen := visited[g.ID]; seen {
			continue
		}
		visited[g.ID] = struct{}{}
		queue = append(queue, aliasQueueItem{group: g, depth: 0})
	}

	var match *domain.GlobalModel
	var sawUnverified bool
	for len(queue) > 0 {
		item := queue[0]
		queue = queue[1:]
		s.collectGroupDeploymentPricing(ctx, item.group.ID, &match, &sawUnverified)
		if item.depth < maxAliasFallbackDepth {
			queue = s.enqueueFallbackTargets(ctx, orgID, item.group, item.depth+1, visited, queue)
		}
	}
	return match, sawUnverified
}

func (s *Service) collectGroupDeploymentPricing(ctx context.Context, groupID string, match **domain.GlobalModel, sawUnverified *bool) {
	deps, err := s.deps.Store.ListDeploymentsByGroup(ctx, groupID)
	if err != nil {
		return
	}
	for _, dep := range deps {
		if dep == nil || dep.Status == domain.DeploymentStatusDisabled {
			continue
		}
		gm := dep.GlobalModel
		if gm == nil && dep.GlobalModelID != "" {
			gm, _ = s.deps.Store.GetGlobalModel(ctx, dep.GlobalModelID)
		}
		if gm == nil {
			continue
		}
		status := domain.ResolvePricingStatus(gm)
		if status == domain.PricingStatusVerified || status == domain.PricingStatusCustom {
			MergeMaxTokenModel(match, gm)
		} else {
			*sawUnverified = true
		}
	}
}

func (s *Service) enqueueFallbackTargets(
	ctx context.Context,
	orgID string,
	group *domain.ModelGroup,
	nextDepth int,
	visited map[string]struct{},
	queue []aliasQueueItem,
) []aliasQueueItem {
	targets := collectGroupFallbackIDs(group)
	for _, target := range targets {
		target = strings.TrimSpace(target)
		if target == "" || nextDepth > maxAliasFallbackDepth {
			continue
		}
		fbGroup, err := s.deps.Store.GetModelGroupByID(ctx, target)
		if err != nil || fbGroup == nil || fbGroup.OrgID != orgID {
			fbGroup, err = s.deps.Store.GetModelGroupByAlias(ctx, orgID, target)
		}
		if err != nil || fbGroup == nil || fbGroup.ID == "" {
			continue
		}
		if _, seen := visited[fbGroup.ID]; seen {
			continue
		}
		visited[fbGroup.ID] = struct{}{}
		queue = append(queue, aliasQueueItem{group: fbGroup, depth: nextDepth})
	}
	return queue
}

func collectGroupFallbackIDs(group *domain.ModelGroup) []string {
	targets := make([]string, 0, len(group.FallbackGroupIDs)+len(group.FallbackTargets)+len(group.ContextWindowFallbacks)+len(group.ContentPolicyFallbacks)+len(group.SaturationFallbacks))
	targets = append(targets, group.FallbackGroupIDs...)
	for _, ft := range group.FallbackTargets {
		targets = append(targets, ft.GroupAliasOrID)
	}
	for _, ft := range group.ContextWindowFallbacks {
		targets = append(targets, ft.GroupAliasOrID)
	}
	for _, ft := range group.ContentPolicyFallbacks {
		targets = append(targets, ft.GroupAliasOrID)
	}
	for _, ft := range group.SaturationFallbacks {
		targets = append(targets, ft.GroupAliasOrID)
	}
	return targets
}

// TokenBudgetUpperBound requires an unambiguous catalog model or org
// model-group alias and prices the input plus the full caller/model output
// allowance at conservative integer micro-dollar rates. Unknown pricing and
// unbounded outputs fail closed.
func (s *Service) TokenBudgetUpperBound(ctx context.Context, orgID, model string, inputTokens, requestedOutput int) (int64, error) {
	match, err := s.resolveBudgetPricingModel(ctx, orgID, model)
	if err != nil {
		return 0, err
	}
	return s.computeBoundedTokenCost(model, match, inputTokens, requestedOutput)
}

func (s *Service) resolveBudgetPricingModel(ctx context.Context, orgID, model string) (*domain.GlobalModel, error) {
	match, sawUnverified, err := s.matchDirectCatalogModel(ctx, model)
	if err != nil {
		return nil, err
	}
	if match != nil {
		return match, nil
	}
	if sawUnverified {
		return nil, ErrBudgetPricingUnverified
	}
	aliasMatch, aliasUnverified, aliasFound := s.ResolveAliasBudgetModel(ctx, orgID, model)
	if aliasMatch != nil {
		return aliasMatch, nil
	}
	if aliasUnverified {
		return nil, ErrBudgetPricingUnverified
	}
	if !s.isVirtualPreRouterAlias(model) && !aliasFound {
		return nil, fmt.Errorf("no catalog pricing for model %q", model)
	}
	catalogMax, err := s.resolveCatalogSummaryMax(ctx)
	if err != nil {
		return nil, err
	}
	if catalogMax == nil {
		return nil, errors.New("no known catalog pricing")
	}
	return catalogMax, nil
}

func (s *Service) matchDirectCatalogModel(ctx context.Context, model string) (*domain.GlobalModel, bool, error) {
	_, bareModel, canonicalID := config.ParseProviderModel(model)
	models, err := s.BudgetModelCandidates(ctx, "", model)
	if err != nil {
		return nil, false, err
	}
	var match *domain.GlobalModel
	var sawUnverified bool
	for _, gm := range models {
		if gm == nil {
			continue
		}
		if !modelMatchesUnqualified(gm, model, bareModel, canonicalID) {
			continue
		}
		status := domain.ResolvePricingStatus(gm)
		if status == domain.PricingStatusVerified || status == domain.PricingStatusCustom {
			MergeMaxTokenModel(&match, gm)
		} else {
			sawUnverified = true
		}
	}
	return match, sawUnverified, nil
}

func modelMatchesUnqualified(gm *domain.GlobalModel, model, bareModel, canonicalID string) bool {
	return gm.ID == model || gm.ID == canonicalID || gm.ModelName == model || (bareModel != "" && gm.ModelName == bareModel)
}

func (s *Service) resolveCatalogSummaryMax(ctx context.Context) (*domain.GlobalModel, error) {
	if summaryLookup := s.capabilities().GlobalModelPricingSummary; summaryLookup != nil {
		summary, err := summaryLookup.GetGlobalModelPricingSummary(ctx)
		if err != nil {
			return nil, err
		}
		if s.deps.Stats != nil {
			s.deps.Stats.PricingSummaries.Add(1)
			if summary.Rebuilt {
				s.deps.Stats.CatalogScans.Add(1)
			}
		}
		if !summary.HasPricedModels {
			return nil, nil
		}
		return &domain.GlobalModel{
			PricingStatus:              domain.PricingStatusVerified,
			PricingProvenanceSource:    "catalog-summary",
			InputCostMicrosPer1M:       summary.InputCostMicrosPer1M,
			CachedInputCostMicrosPer1M: summary.CachedInputCostMicrosPer1M,
			CacheWriteCostMicrosPer1M:  summary.CacheWriteCostMicrosPer1M,
			OutputCostMicrosPer1M:      summary.OutputCostMicrosPer1M,
			ReasoningCostMicrosPer1M:   summary.ReasoningCostMicrosPer1M,
			MaxOutputTokens:            summary.MaxOutputTokens,
		}, nil
	}
	if s.deps.Stats != nil {
		s.deps.Stats.CatalogScans.Add(1)
	}
	if s.deps.Store == nil {
		return nil, nil
	}
	allModels, err := s.deps.Store.ListGlobalModels(ctx)
	if err != nil {
		return nil, err
	}
	var catalogMax *domain.GlobalModel
	for _, gm := range allModels {
		if gm == nil {
			continue
		}
		status := domain.ResolvePricingStatus(gm)
		if status == domain.PricingStatusVerified || status == domain.PricingStatusCustom {
			MergeMaxTokenModel(&catalogMax, gm)
		}
	}
	return catalogMax, nil
}

func (s *Service) computeBoundedTokenCost(model string, match *domain.GlobalModel, inputTokens, requestedOutput int) (int64, error) {
	maxOutput := requestedOutput
	if maxOutput == 0 {
		maxOutput = match.MaxOutputTokens
	}
	if requestedOutput < 0 {
		maxOutput = 0
	}
	if maxOutput <= 0 && requestedOutput >= 0 {
		return 0, fmt.Errorf("model %q has no enforceable maximum output", model)
	}
	bound, ok := finops.EstimateTokenCostUpperBound(match, inputTokens, maxOutput)
	if !ok {
		return 0, fmt.Errorf("model %q has unknown or incomplete pricing", model)
	}
	if bound == 0 && finops.IsAttestedZeroCost(match) && s.ZeroCostAdmissionAllowed() {
		return 0, nil
	}
	return max(1, bound), nil
}

func (s *Service) reservationLeaseRenewInterval() time.Duration {
	if s != nil && s.deps.Stats != nil && s.deps.Stats.LeaseRenewInterval > 0 {
		return s.deps.Stats.LeaseRenewInterval
	}
	return defaultReservationLeaseRenewInterval
}

// StartReservationLeaseRenewer periodically extends legacy reservation leases
// while a budgeted request is in flight.
func (s *Service) StartReservationLeaseRenewer(ctx context.Context, id *domain.IdentityContext, requestID string) func() {
	return s.StartReservationLeaseRenewerWithDescriptors(ctx, id, nil, requestID)
}

// StartReservationLeaseRenewerWithDescriptors periodically extends both legacy
// and extended descriptor reservation leases while a request is in flight.
func (s *Service) StartReservationLeaseRenewerWithDescriptors(
	ctx context.Context,
	id *domain.IdentityContext,
	descriptors []domain.RateLimitDescriptor,
	requestID string,
) func() {
	hasLegacy := HasLegacyBudget(id)
	hasDesc := DescriptorsHaveBudget(descriptors)
	if s == nil || s.deps.Limiter == nil || (!hasLegacy && !hasDesc) || requestID == "" {
		return func() {}
	}
	if ctx == nil {
		ctx = context.Background()
	}
	orgID := ""
	if id != nil {
		orgID = id.OrgID
	}
	interval := s.reservationLeaseRenewInterval()
	leaseCtx, cancelLease := context.WithCancel(ctx)
	var wg sync.WaitGroup
	wg.Go(func() {
		s.runReservationLeaseLoop(leaseCtx, id, orgID, descriptors, requestID, hasLegacy, hasDesc, interval)
	})
	var stopOnce sync.Once
	return func() {
		stopOnce.Do(func() {
			cancelLease()
			wg.Wait()
		})
	}
}

func (s *Service) runReservationLeaseLoop(
	leaseCtx context.Context,
	id *domain.IdentityContext,
	orgID string,
	descriptors []domain.RateLimitDescriptor,
	requestID string,
	hasLegacy, hasDesc bool,
	interval time.Duration,
) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-leaseCtx.Done():
			return
		case <-ticker.C:
			s.renewLeaseOnce(leaseCtx, id, orgID, descriptors, requestID, hasLegacy, hasDesc)
		}
	}
}

func (s *Service) renewLeaseOnce(
	leaseCtx context.Context,
	id *domain.IdentityContext,
	orgID string,
	descriptors []domain.RateLimitDescriptor,
	requestID string,
	hasLegacy, hasDesc bool,
) {
	renewCtx, cancelRenew := context.WithTimeout(leaseCtx, defaultLeaseRenewCallTimeout)
	defer cancelRenew()

	var err error
	if hasLegacy {
		err = s.deps.Limiter.RenewReservationLease(renewCtx, id, requestID, defaultReservationLeaseTTLSec)
	}
	if hasDesc {
		descErr := s.deps.Limiter.RenewDescriptorLeases(renewCtx, orgID, descriptors, requestID, defaultReservationLeaseTTLSec)
		if err == nil {
			err = descErr
		}
	}
	if err != nil {
		if leaseCtx.Err() == nil {
			logger.Warn("Reservation lease renewal failed",
				slog.String("component", "budget"),
				slog.String("request_id", requestID),
				slog.String("error", err.Error()),
			)
		}
		return
	}
	if s.deps.Stats != nil {
		s.deps.Stats.LeaseRenewals.Add(1)
	}
}

// WrapBudgetRelease wraps a raw legacy budget release function with automatic
// lease renewal shutdown and fallback spend recording when SpendWorker is nil.
func (s *Service) WrapBudgetRelease(ctx context.Context, id *domain.IdentityContext, requestID string, release func(int, int64)) func(actualTokens int, overrideCostMicros int64) {
	return s.WrapBudgetReleaseWithRenewerAndSettlement(id, requestID, requestID, s.StartReservationLeaseRenewer(ctx, id, requestID), release)
}

// WrapBudgetReleaseWithRenewerAndSettlement guarantees single-shot settlement
// and lease-renewer teardown for a legacy budget reservation.
func (s *Service) WrapBudgetReleaseWithRenewerAndSettlement(
	id *domain.IdentityContext,
	requestID, settlementID string,
	stopRenewer func(),
	release func(int, int64),
) func(actualTokens int, overrideCostMicros int64) {
	if stopRenewer == nil {
		stopRenewer = func() {}
	}
	var once sync.Once
	return func(actualTokens int, overrideCostMicros int64) {
		once.Do(func() {
			stopRenewer()
			cost := int64(-2)
			if actualTokens < 0 {
				cost = -1
			} else if overrideCostMicros >= 0 {
				cost = overrideCostMicros
			}
			release(actualTokens, cost)
			if actualTokens >= 0 && overrideCostMicros >= 0 && s.deps.SpendWorker == nil && s.deps.Limiter != nil && id != nil {
				settleCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				defer cancel()
				_ = s.deps.Limiter.RecordSpendIncrementForUserEvent(settleCtx, settlementID, requestID, id.VirtualKeyID, id.TeamID, id.UserID, id.OrgID, overrideCostMicros)
			}
		})
	}
}

// MergeVerifiedBudgetModel merges verified or custom pricing from gm into *match
// and marks *sawUnverified when an unverified model record is encountered.
func MergeVerifiedBudgetModel(match **domain.GlobalModel, sawUnverified *bool, gm *domain.GlobalModel) {
	if gm == nil {
		return
	}
	status := domain.ResolvePricingStatus(gm)
	if status != domain.PricingStatusVerified && status != domain.PricingStatusCustom {
		*sawUnverified = true
		return
	}
	if *match == nil {
		copyGM := *gm
		copyGM.ModalityPricingJSON = CloneModalityPricing(gm.ModalityPricingJSON)
		*match = &copyGM
		return
	}
	mergeModelPricingFields(*match, gm)
}

// ResolveMatchedVerifiedModel locates the conservative verified/custom pricing
// envelope for a direct model name or org model-group alias.
func (s *Service) ResolveMatchedVerifiedModel(ctx context.Context, orgID, model string) (*domain.GlobalModel, bool, error) {
	_, bareModel, canonicalID := config.ParseProviderModel(model)
	qualifiedProvider, qualified := parseQualifiedModelProvider(model)
	lookupProvider := domain.ProviderType("")
	if qualified {
		lookupProvider = qualifiedProvider
	}
	models, err := s.BudgetModelCandidates(ctx, lookupProvider, model)
	if err != nil {
		return nil, false, err
	}
	match, sawUnverified := matchVerifiedInCandidates(models, model, bareModel, canonicalID, qualifiedProvider, qualified)
	if match == nil && !sawUnverified && orgID != "" && s.deps.Store != nil {
		s.resolveAliasVerifiedDeployments(ctx, orgID, model, &match, &sawUnverified)
	}
	return match, sawUnverified, nil
}

func parseQualifiedModelProvider(model string) (domain.ProviderType, bool) {
	if slash := strings.IndexByte(model, '/'); slash > 0 && config.IsKnownProviderAlias(model[:slash]) {
		return config.NormalizeProvider(model[:slash]), true
	}
	return "", false
}

func matchVerifiedInCandidates(
	models []*domain.GlobalModel,
	model, bareModel, canonicalID string,
	qualifiedProvider domain.ProviderType,
	qualified bool,
) (*domain.GlobalModel, bool) {
	var match *domain.GlobalModel
	var sawUnverified bool
	for _, gm := range models {
		if gm == nil {
			continue
		}
		var isMatch bool
		if qualified {
			isMatch = config.NormalizeProvider(string(gm.Provider)) == qualifiedProvider &&
				(gm.ID == canonicalID || gm.ID == model || (bareModel != "" && gm.ModelName == bareModel))
		} else {
			isMatch = modelMatchesUnqualified(gm, model, bareModel, canonicalID)
		}
		if isMatch {
			MergeVerifiedBudgetModel(&match, &sawUnverified, gm)
		}
	}
	return match, sawUnverified
}

func (s *Service) resolveAliasVerifiedDeployments(ctx context.Context, orgID, model string, match **domain.GlobalModel, sawUnverified *bool) {
	mg, mgErr := s.deps.Store.GetModelGroupByAlias(ctx, orgID, model)
	if mgErr != nil || mg == nil {
		return
	}
	deps, depErr := s.deps.Store.ListDeploymentsByGroup(ctx, mg.ID)
	if depErr != nil {
		return
	}
	for _, dep := range deps {
		if dep == nil || dep.Status == domain.DeploymentStatusDisabled {
			continue
		}
		gm := dep.GlobalModel
		if gm == nil && dep.GlobalModelID != "" {
			gm, _ = s.deps.Store.GetGlobalModel(ctx, dep.GlobalModelID)
		}
		MergeVerifiedBudgetModel(match, sawUnverified, gm)
	}
}

// CloneModalityPricing returns a shallow copy of src, or nil when empty.
func CloneModalityPricing(src map[string]any) map[string]any {
	if len(src) == 0 {
		return nil
	}
	return maps.Clone(src)
}

// MergeModalityPricing folds the highest per-key integer micro-dollar modality
// rates from src into dst.ModalityPricingJSON.
func MergeModalityPricing(dst *domain.GlobalModel, src map[string]any) {
	if dst == nil || len(src) == 0 {
		return
	}
	if dst.ModalityPricingJSON == nil {
		dst.ModalityPricingJSON = make(map[string]any, len(src))
	}
	for key, value := range src {
		rate, ok := modalityRate(value)
		if !ok {
			continue
		}
		current, exists := modalityRate(dst.ModalityPricingJSON[key])
		if !exists || rate > current {
			dst.ModalityPricingJSON[key] = rate
		}
	}
}

func modalityRate(value any) (int64, bool) {
	switch v := value.(type) {
	case int:
		if v < 0 {
			return 0, false
		}
		return int64(v), true
	case int64:
		if v < 0 {
			return 0, false
		}
		return v, true
	case float64:
		if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 || v >= float64(math.MaxInt64) {
			return 0, false
		}
		return int64(math.Ceil(v)), true
	default:
		return 0, false
	}
}

// EstimateInputCostMicros computes a conservative integer micro-dollar input
// cost estimate for partial or abandoned streams.
func (s *Service) EstimateInputCostMicros(orgID, model string, gm *domain.GlobalModel, inputTokens int) int64 {
	if inputTokens <= 0 {
		return 0
	}
	if gm != nil {
		if cost, ok := finops.EstimateTokenCostUpperBound(gm, inputTokens, 0); ok {
			return cost
		}
		if cost := finops.CalculateCostMicros(gm, domain.TokenUsage{PromptTokens: inputTokens, TotalTokens: inputTokens}); cost > 0 {
			return cost
		}
	}
	if s != nil && s.deps.Store != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if cost, err := s.TokenBudgetUpperBound(ctx, orgID, model, inputTokens, -1); err == nil && cost >= 0 {
			return cost
		}
	}
	return 0
}

// EstimatePartialCostMicros estimates integer micro-dollar cost for partial
// usage collected before an early stream termination or error.
func (s *Service) EstimatePartialCostMicros(orgID, model string, gm *domain.GlobalModel, usage domain.TokenUsage) int64 {
	if gm != nil {
		if cost := finops.CalculateCostMicros(gm, usage); cost > 0 {
			return cost
		}
	}
	return s.EstimateInputCostMicros(orgID, model, gm, usage.PromptTokens)
}

// PostDispatchSettlement holds deferred quota reconciliation and spend
// accounting state for a single inference request.
type PostDispatchSettlement struct {
	IDCtx                  *domain.IdentityContext
	ReqID                  string
	TraceID                string
	Endpoint               string
	Modality               domain.ModalityType
	RequestedModel         string
	EstTokens              int
	IsStream               bool
	ActualTokensReconciled bool
	FirstProviderAttempt   func() *domain.Deployment
	Meta                   *router.ExecutionMeta
	SelectedDep            *domain.Deployment
	DispatchErr            error
	ReqCtx                 context.Context
	ReleaseQuota           func(actualTokens int, overrideCostMicros int64)
	ReleaseUsage           func(actualInput, actualOutput int, overrideCostMicros int64)
	CancelQuota            func()
	StreamAccounting       *StreamAccountingTracker

	partialMu          sync.Mutex
	partialUsage       *domain.TokenUsage
	partialOutputRunes int
}

// TrackDispatch instruments ctx to record the first provider deployment attempted.
func (p *PostDispatchSettlement) TrackDispatch(ctx context.Context) context.Context {
	ctx, p.FirstProviderAttempt = router.TrackProviderDispatch(ctx)
	return ctx
}

// RecordPartialUsage stores the latest streamed TokenUsage snapshot.
func (p *PostDispatchSettlement) RecordPartialUsage(u *domain.TokenUsage) {
	if p == nil || u == nil {
		return
	}
	cp := *u
	p.partialMu.Lock()
	p.partialUsage = &cp
	p.partialMu.Unlock()
}

// RecordOutputChunk refreshes the stream heartbeat and accumulates partial output runes.
func (p *PostDispatchSettlement) RecordOutputChunk(chunk *domain.CanonicalStreamChunk) {
	if p == nil || chunk == nil {
		return
	}
	if p.StreamAccounting != nil {
		p.StreamAccounting.Heartbeat()
	}
	if chunk.Usage != nil {
		p.RecordPartialUsage(chunk.Usage)
	}
	var runes int
	for i := range chunk.Choices {
		d := &chunk.Choices[i].Delta
		runes += utf8.RuneCountInString(d.Content)
		runes += utf8.RuneCountInString(d.ReasoningContent)
		for _, tc := range d.ToolCalls {
			runes += utf8.RuneCountInString(tc.Function.Name)
			runes += utf8.RuneCountInString(tc.Function.Arguments)
		}
	}
	if runes > 0 {
		p.partialMu.Lock()
		p.partialOutputRunes += runes
		p.partialMu.Unlock()
	}
}

// EffectivePartialUsage synthesizes conservative token usage from streamed
// usage chunks and accumulated output runes.
func (p *PostDispatchSettlement) EffectivePartialUsage() domain.TokenUsage {
	if p == nil {
		return domain.TokenUsage{}
	}
	p.partialMu.Lock()
	u := p.partialUsage
	outRunes := p.partialOutputRunes
	p.partialMu.Unlock()

	usage := domain.TokenUsage{PromptTokens: p.EstTokens}
	if u != nil {
		if u.PromptTokens > 0 {
			usage.PromptTokens = u.PromptTokens
		}
		if u.CompletionTokens > 0 {
			usage.CompletionTokens = u.CompletionTokens
		}
		usage.CachedPromptTokens = u.CachedPromptTokens
		usage.CacheCreationTokens = u.CacheCreationTokens
		usage.ReasoningTokens = u.ReasoningTokens
	}
	if outRunes > 0 {
		estOut := max((outRunes+3)/4, 1)
		if estOut > usage.CompletionTokens {
			usage.CompletionTokens = estOut
		}
	}
	usage.TotalTokens = usage.PromptTokens + usage.CompletionTokens
	return usage
}

type settlementDeploymentMeta struct {
	gm            *domain.GlobalModel
	depID         string
	provider      domain.ProviderType
	pricingVer    int
	resolvedModel string
	resetPeriod   string
}

// SettleQuotaOnReturn reconciles or cancels any un-reconciled quota reservation
// on handler exit, charging conservative partial usage whenever at least one
// upstream provider attempt was dispatched.
func (s *Service) SettleQuotaOnReturn(p *PostDispatchSettlement) {
	if p == nil || (p.ReleaseQuota == nil && p.ReleaseUsage == nil) || p.ActualTokensReconciled {
		return
	}
	if p.FirstProviderAttempt == nil || p.FirstProviderAttempt() == nil {
		cancelPreDispatchSettlement(p)
		return
	}

	depMeta := resolveSettlementDeploymentMeta(p)
	orgID := ""
	if p.IDCtx != nil {
		orgID = p.IDCtx.OrgID
	}
	partialUsage := p.EffectivePartialUsage()
	partialCostMicros := s.EstimatePartialCostMicros(orgID, p.RequestedModel, depMeta.gm, partialUsage)
	extraAttempts := AggregateAdditionalBillableAttempts(p.Meta)
	statusCode := StreamAccountingStatusCode(p.ReqCtx, p.DispatchErr)

	settlement := domain.StreamSettlement{Action: domain.StreamSettlementAlreadySettled}
	if p.StreamAccounting != nil {
		settlement, _ = p.StreamAccounting.Finish(&partialUsage, p.Meta, statusCode, p.DispatchErr)
	}

	releaseSettlementQuotas(p, partialUsage, partialCostMicros, extraAttempts)

	if len(extraAttempts.Items) > 0 {
		_ = s.PersistAdditionalBillableAttempts(p.ReqCtx, p.IDCtx, p.ReqID, p.TraceID, p.Endpoint, p.Modality, p.RequestedModel, p.IsStream, extraAttempts)
	}
	s.recordPostDispatchSpend(p, depMeta, partialUsage, partialCostMicros, statusCode, settlement)
}

func cancelPreDispatchSettlement(p *PostDispatchSettlement) {
	if p.StreamAccounting != nil {
		_, _ = p.StreamAccounting.Finish(nil, p.Meta, StreamAccountingStatusCode(p.ReqCtx, p.DispatchErr), p.DispatchErr)
	}
	switch {
	case p.CancelQuota != nil:
		p.CancelQuota()
	case p.ReleaseUsage != nil:
		p.ReleaseUsage(0, 0, 0)
	case p.ReleaseQuota != nil:
		p.ReleaseQuota(0, -1)
	}
}

func resolveSettlementDeploymentMeta(p *PostDispatchSettlement) settlementDeploymentMeta {
	res := settlementDeploymentMeta{resolvedModel: p.RequestedModel}
	dep := p.SelectedDep
	if dep == nil && p.FirstProviderAttempt != nil {
		dep = p.FirstProviderAttempt()
	}
	if p.Meta != nil && p.Meta.WinningDeployment != nil {
		dep = p.Meta.WinningDeployment
	}
	if dep != nil {
		res.depID = dep.ID
		res.gm = dep.GlobalModel
		if dep.GlobalModel != nil {
			res.provider = dep.GlobalModel.Provider
			res.pricingVer = dep.GlobalModel.PricingVersion
			if dep.GlobalModel.ModelName != "" {
				res.resolvedModel = dep.GlobalModel.ModelName
			}
		}
	}
	if p.Meta != nil && p.Meta.WinningDeployment != nil {
		res.resetPeriod = p.Meta.WinningDeployment.BudgetResetPeriod
	} else if p.SelectedDep != nil {
		res.resetPeriod = p.SelectedDep.BudgetResetPeriod
	}
	return res
}

func releaseSettlementQuotas(
	p *PostDispatchSettlement,
	partialUsage domain.TokenUsage,
	partialCostMicros int64,
	extraAttempts AdditionalBillableTotals,
) {
	totalCost := domain.AddSafeMicroDollars(partialCostMicros, extraAttempts.CostMicros)
	if p.ReleaseUsage != nil {
		p.ReleaseUsage(
			partialUsage.PromptTokens+extraAttempts.PromptTokens,
			partialUsage.CompletionTokens+extraAttempts.CompletionTokens,
			totalCost,
		)
		return
	}
	p.ReleaseQuota(partialUsage.TotalTokens+extraAttempts.TotalTokens, totalCost)
}

func (s *Service) recordPostDispatchSpend(
	p *PostDispatchSettlement,
	depMeta settlementDeploymentMeta,
	partialUsage domain.TokenUsage,
	partialCostMicros int64,
	statusCode int,
	settlement domain.StreamSettlement,
) {
	if s == nil || s.deps.SpendWorker == nil || p.IDCtx == nil {
		return
	}
	settleCtx := context.Background()
	if p.ReqCtx != nil {
		settleCtx = context.WithoutCancel(p.ReqCtx)
	}
	settleCtx, cancel := context.WithTimeout(settleCtx, 2*time.Second)
	defer cancel()

	var provenance string
	if depMeta.gm != nil {
		provenance = depMeta.gm.PricingProvenanceSource
	}
	var latMs, ttftMs int64
	var retries int
	var fb bool
	if p.Meta != nil {
		latMs = p.Meta.LatencyMs
		ttftMs = p.Meta.TTFTMs
		retries = p.Meta.RetryCount
		fb = p.Meta.FallbackAttempted
	}
	settleEvent := EnrichSpendEventFromContext(p.ReqCtx, domain.SpendEvent{
		RequestID:               p.ReqID,
		TraceID:                 p.TraceID,
		OrgID:                   p.IDCtx.OrgID,
		TeamID:                  p.IDCtx.TeamID,
		UserID:                  p.IDCtx.UserID,
		VirtualKeyID:            p.IDCtx.VirtualKeyID,
		Endpoint:                p.Endpoint,
		Modality:                p.Modality,
		RequestedModel:          p.RequestedModel,
		ResolvedModel:           depMeta.resolvedModel,
		Provider:                depMeta.provider,
		DeploymentID:            depMeta.depID,
		PricingVersion:          depMeta.pricingVer,
		PricingStatus:           domain.ResolvePricingStatus(depMeta.gm),
		PricingProvenanceSource: provenance,
		Usage:                   partialUsage,
		CostMicros:              partialCostMicros,
		LatencyMs:               latMs,
		TTFTMs:                  ttftMs,
		StatusCode:              statusCode,
		IsStream:                p.IsStream,
		FallbackAttempted:       fb,
		RetryCount:              retries,
		CreatedAt:               time.Now().UTC(),
	})
	if settleEvent.DeploymentBudgetResetPeriod == "" {
		settleEvent.DeploymentBudgetResetPeriod = depMeta.resetPeriod
	}
	if p.StreamAccounting != nil {
		_ = s.RecordStreamSettlement(settleCtx, settlement, settleEvent)
		return
	}
	_ = s.deps.SpendWorker.Record(settleCtx, settleEvent)
}
