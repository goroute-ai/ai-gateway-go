package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/finops"
	"github.com/goroute-ai/ai-gateway-go/internal/httpx"
	"github.com/goroute-ai/ai-gateway-go/internal/logger"
	"github.com/goroute-ai/ai-gateway-go/internal/router"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

const (
	defaultReservationLeaseRenewInterval = 15 * time.Minute
	defaultReservationLeaseTTLSec        = 3600
	defaultLeaseRenewCallTimeout         = 5 * time.Second
	aliasBudgetCacheTTL                  = 2 * time.Second
	maxAliasFallbackDepth                = 3
)

type aliasBudgetCacheEntry struct {
	rev           uint64
	expiresAt     time.Time
	model         *domain.GlobalModel
	sawUnverified bool
	found         bool
}

type budgetLookupStats struct {
	indexedLookups     atomic.Uint64
	catalogScans       atomic.Uint64
	budgetedChecks     atomic.Uint64
	pricingSummaries   atomic.Uint64
	aliasResolutions   atomic.Uint64
	aliasCacheHits     atomic.Uint64
	leaseRenewals      atomic.Uint64
	leaseRenewInterval time.Duration
}

var (
	errBudgetPricingUnverified = errors.New("budget model pricing is unverified")
	errModalityPricingMissing  = errors.New("modality pricing is missing")
)

func (s *GatewayServer) clearAliasBudgetCache() {
	if s == nil {
		return
	}
	s.aliasBudgetMu.Lock()
	clear(s.aliasBudgetCache)
	s.aliasBudgetMu.Unlock()
}

func rejectBudgetedUnsupported(w http.ResponseWriter, id *domain.IdentityContext, stats ...*budgetLookupStats) bool {
	if !identityHasBudget(id) {
		return false
	}
	if len(stats) > 0 && stats[0] != nil {
		stats[0].budgetedChecks.Add(1)
	}
	httpx.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusServiceUnavailable, Type: domain.ErrorTypeBudgetExceeded, Code: errCodeBudgetEstimateUnavailable, Message: "This modality has no safe pre-dispatch upper-bound cost estimator"})
	return true
}

func identityHasBudget(id *domain.IdentityContext) bool {
	return id != nil && (id.KeyMaxBudgetMicros > 0 || id.TeamMaxBudgetMicros > 0 || id.UserMaxBudgetMicros > 0 || id.OrgMaxBudgetMicros > 0 || id.ProjectMaxBudgetMicros > 0 || id.TeamMemberMaxBudgetMicros > 0)
}

func (s *GatewayServer) budgetModelCandidates(ctx context.Context, provider domain.ProviderType, model string) ([]*domain.GlobalModel, error) {
	_, bareModel, _ := config.ParseProviderModel(model)
	if bareModel != "" {
		if indexed, ok := s.repo.(storage.GlobalModelNameLookup); ok {
			if s.budgetStats != nil {
				s.budgetStats.indexedLookups.Add(1)
			}
			return indexed.ListGlobalModelsByName(ctx, provider, bareModel)
		}
	}
	if s.budgetStats != nil {
		s.budgetStats.catalogScans.Add(1)
	}
	return s.repo.ListGlobalModels(ctx)
}

func (s *GatewayServer) zeroCostAdmissionAllowed() bool {
	if s == nil || s.cfg == nil {
		return true
	}
	return !strings.EqualFold(strings.TrimSpace(s.cfg.FinOps.AttestedZeroCostAdmission), "deny")
}

func mergeMaxTokenModel(dst **domain.GlobalModel, gm *domain.GlobalModel) {
	if gm == nil {
		return
	}
	if *dst == nil {
		*dst = &domain.GlobalModel{PricingStatus: domain.PricingStatusVerified}
	}
	quoted := *dst
	if gm.InputCostMicrosPer1M > quoted.InputCostMicrosPer1M {
		quoted.InputCostMicrosPer1M = gm.InputCostMicrosPer1M
	}
	if gm.CachedInputCostMicrosPer1M > quoted.CachedInputCostMicrosPer1M {
		quoted.CachedInputCostMicrosPer1M = gm.CachedInputCostMicrosPer1M
	}
	if gm.CacheWriteCostMicrosPer1M > quoted.CacheWriteCostMicrosPer1M {
		quoted.CacheWriteCostMicrosPer1M = gm.CacheWriteCostMicrosPer1M
	}
	if gm.OutputCostMicrosPer1M > quoted.OutputCostMicrosPer1M {
		quoted.OutputCostMicrosPer1M = gm.OutputCostMicrosPer1M
	}
	if gm.ReasoningCostMicrosPer1M > quoted.ReasoningCostMicrosPer1M {
		quoted.ReasoningCostMicrosPer1M = gm.ReasoningCostMicrosPer1M
	}
	if gm.ImageCostMicrosBase > quoted.ImageCostMicrosBase {
		quoted.ImageCostMicrosBase = gm.ImageCostMicrosBase
	}
	if gm.ImageCostMicrosHD > quoted.ImageCostMicrosHD {
		quoted.ImageCostMicrosHD = gm.ImageCostMicrosHD
	}
	if gm.AudioSTTCostMicrosPerSecond > quoted.AudioSTTCostMicrosPerSecond {
		quoted.AudioSTTCostMicrosPerSecond = gm.AudioSTTCostMicrosPerSecond
	}
	if gm.AudioTTSCostMicrosPer1KChars > quoted.AudioTTSCostMicrosPer1KChars {
		quoted.AudioTTSCostMicrosPer1KChars = gm.AudioTTSCostMicrosPer1KChars
	}
	mergeModalityPricing(quoted, gm.ModalityPricingJSON)
	if gm.MaxOutputTokens > quoted.MaxOutputTokens {
		quoted.MaxOutputTokens = gm.MaxOutputTokens
	}
	if quoted.PricingProvenanceSource == "" && strings.TrimSpace(gm.PricingProvenanceSource) != "" {
		quoted.PricingProvenanceSource = gm.PricingProvenanceSource
	}
}

func (s *GatewayServer) currentRoutingRevision() uint64 {
	if s == nil || s.repo == nil {
		return 0
	}
	if rp, ok := s.repo.(storage.RoutingRevisionProvider); ok {
		return rp.RoutingRevision()
	}
	return 0
}

func (s *GatewayServer) isVirtualPreRouterAlias(model string) bool {
	trimmed := strings.TrimSpace(model)
	if strings.EqualFold(trimmed, router.VirtualAliasAuto) {
		return true
	}
	if s == nil || s.intelligentRouter == nil {
		return false
	}
	reg := s.intelligentRouter.PreRouters()
	return reg != nil && reg.IsVirtualAlias(trimmed)
}

func (s *GatewayServer) seedAliasBudgetGroups(ctx context.Context, orgID, alias string) []*domain.ModelGroup {
	if strings.EqualFold(strings.TrimSpace(alias), router.VirtualAliasAuto) {
		var groups []*domain.ModelGroup
		for _, tierAlias := range []string{"fast", "reasoning", "coding"} {
			if mg, err := s.repo.GetModelGroupByAlias(ctx, orgID, tierAlias); err == nil && mg != nil && mg.IsActive {
				groups = append(groups, mg)
			}
		}
		return groups
	}
	if s.isVirtualPreRouterAlias(alias) {
		all, err := s.repo.ListModelGroups(ctx, orgID)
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
	if mg, err := s.repo.GetModelGroupByAlias(ctx, orgID, alias); err == nil && mg != nil {
		return []*domain.ModelGroup{mg}
	}
	return nil
}

func (s *GatewayServer) resolveAliasBudgetModel(ctx context.Context, orgID, alias string) (*domain.GlobalModel, bool, bool) {
	if s == nil || s.repo == nil || orgID == "" || alias == "" {
		return nil, false, false
	}
	rev := s.currentRoutingRevision()
	now := s.nowUTC()
	cacheKey := orgID + "\x00" + alias

	s.aliasBudgetMu.RLock()
	if entry, ok := s.aliasBudgetCache[cacheKey]; ok && entry.rev == rev && now.Before(entry.expiresAt) {
		s.aliasBudgetMu.RUnlock()
		if s.budgetStats != nil {
			s.budgetStats.aliasCacheHits.Add(1)
		}
		if entry.model == nil {
			return nil, entry.sawUnverified, entry.found
		}
		cp := *entry.model
		return &cp, entry.sawUnverified, entry.found
	}
	s.aliasBudgetMu.RUnlock()

	if s.budgetStats != nil {
		s.budgetStats.aliasResolutions.Add(1)
	}

	seedGroups := s.seedAliasBudgetGroups(ctx, orgID, alias)
	if len(seedGroups) == 0 {
		return nil, false, false
	}

	type queueItem struct {
		group *domain.ModelGroup
		depth int
	}
	visited := make(map[string]struct{}, len(seedGroups))
	queue := make([]queueItem, 0, len(seedGroups))
	for _, g := range seedGroups {
		if g == nil || g.ID == "" {
			continue
		}
		if _, seen := visited[g.ID]; seen {
			continue
		}
		visited[g.ID] = struct{}{}
		queue = append(queue, queueItem{group: g, depth: 0})
	}

	var match *domain.GlobalModel
	var sawUnverified bool

	enqueueTarget := func(target string, nextDepth int) {
		target = strings.TrimSpace(target)
		if target == "" || nextDepth > maxAliasFallbackDepth {
			return
		}
		fbGroup, err := s.repo.GetModelGroupByID(ctx, target)
		if err != nil || fbGroup == nil || fbGroup.OrgID != orgID {
			fbGroup, err = s.repo.GetModelGroupByAlias(ctx, orgID, target)
		}
		if err != nil || fbGroup == nil || fbGroup.ID == "" {
			return
		}
		if _, seen := visited[fbGroup.ID]; seen {
			return
		}
		visited[fbGroup.ID] = struct{}{}
		queue = append(queue, queueItem{group: fbGroup, depth: nextDepth})
	}

	for len(queue) > 0 {
		item := queue[0]
		queue = queue[1:]

		deps, err := s.repo.ListDeploymentsByGroup(ctx, item.group.ID)
		if err == nil {
			for _, dep := range deps {
				if dep == nil || dep.Status == domain.DeploymentStatusDisabled {
					continue
				}
				gm := dep.GlobalModel
				if gm == nil && dep.GlobalModelID != "" {
					gm, _ = s.repo.GetGlobalModel(ctx, dep.GlobalModelID)
				}
				if gm == nil {
					continue
				}
				status := domain.ResolvePricingStatus(gm)
				if status == domain.PricingStatusVerified || status == domain.PricingStatusCustom {
					mergeMaxTokenModel(&match, gm)
				} else {
					sawUnverified = true
				}
			}
		}

		if item.depth < maxAliasFallbackDepth {
			nextDepth := item.depth + 1
			for _, id := range item.group.FallbackGroupIDs {
				enqueueTarget(id, nextDepth)
			}
			for _, ft := range item.group.FallbackTargets {
				enqueueTarget(ft.GroupAliasOrID, nextDepth)
			}
			for _, ft := range item.group.ContextWindowFallbacks {
				enqueueTarget(ft.GroupAliasOrID, nextDepth)
			}
			for _, ft := range item.group.ContentPolicyFallbacks {
				enqueueTarget(ft.GroupAliasOrID, nextDepth)
			}
			for _, ft := range item.group.SaturationFallbacks {
				enqueueTarget(ft.GroupAliasOrID, nextDepth)
			}
		}
	}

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
	return match, sawUnverified, true
}

// tokenBudgetUpperBound requires an unambiguous catalog model or org model-group
// alias and prices the input plus the full caller/model output allowance at
// conservative rates. Unknown pricing and unbounded outputs fail closed.
func (s *GatewayServer) tokenBudgetUpperBound(ctx context.Context, orgID, model string, inputTokens, requestedOutput int) (int64, error) {
	var match *domain.GlobalModel
	var catalogMax *domain.GlobalModel
	var sawUnverifiedMatch bool

	_, bareModel, canonicalID := config.ParseProviderModel(model)
	models, err := s.budgetModelCandidates(ctx, "", model)
	if err != nil {
		return 0, err
	}
	for _, gm := range models {
		if gm == nil {
			continue
		}
		isMatch := gm.ID == model || gm.ID == canonicalID || gm.ModelName == model || (bareModel != "" && gm.ModelName == bareModel)
		status := domain.ResolvePricingStatus(gm)
		if isMatch && status != domain.PricingStatusVerified && status != domain.PricingStatusCustom {
			sawUnverifiedMatch = true
		}
		if isMatch && (status == domain.PricingStatusVerified || status == domain.PricingStatusCustom) {
			mergeMaxTokenModel(&match, gm)
		}
	}
	if match == nil {
		if sawUnverifiedMatch {
			return 0, errBudgetPricingUnverified
		}
		// Resolve org-scoped ModelGroup aliases (and "auto" tiers) from their actual
		// non-disabled deployments and transitive fallback targets before falling back
		// to catalogMax.
		aliasMatch, aliasUnverified, aliasFound := s.resolveAliasBudgetModel(ctx, orgID, model)
		switch {
		case aliasMatch != nil:
			match = aliasMatch
		case aliasUnverified:
			return 0, errBudgetPricingUnverified
		default:
			if !s.isVirtualPreRouterAlias(model) && !aliasFound {
				return 0, fmt.Errorf("no catalog pricing for model %q", model)
			}
			if summaryLookup, ok := s.repo.(storage.GlobalModelPricingSummaryLookup); ok {
				summary, summaryErr := summaryLookup.GetGlobalModelPricingSummary(ctx)
				if summaryErr != nil {
					return 0, summaryErr
				}
				if s.budgetStats != nil {
					s.budgetStats.pricingSummaries.Add(1)
					if summary.Rebuilt {
						s.budgetStats.catalogScans.Add(1)
					}
				}
				if summary.HasPricedModels {
					catalogMax = &domain.GlobalModel{
						PricingStatus:              domain.PricingStatusVerified,
						PricingProvenanceSource:    "catalog-summary",
						InputCostMicrosPer1M:       summary.InputCostMicrosPer1M,
						CachedInputCostMicrosPer1M: summary.CachedInputCostMicrosPer1M,
						CacheWriteCostMicrosPer1M:  summary.CacheWriteCostMicrosPer1M,
						OutputCostMicrosPer1M:      summary.OutputCostMicrosPer1M,
						ReasoningCostMicrosPer1M:   summary.ReasoningCostMicrosPer1M,
						MaxOutputTokens:            summary.MaxOutputTokens,
					}
				}
			} else {
				if s.budgetStats != nil {
					s.budgetStats.catalogScans.Add(1)
				}
				allModels, listErr := s.repo.ListGlobalModels(ctx)
				if listErr != nil {
					return 0, listErr
				}
				for _, gm := range allModels {
					if gm != nil && (domain.ResolvePricingStatus(gm) == domain.PricingStatusVerified || domain.ResolvePricingStatus(gm) == domain.PricingStatusCustom) {
						mergeMaxTokenModel(&catalogMax, gm)
					}
				}
			}
			match = catalogMax
			if match == nil {
				return 0, errors.New("no known catalog pricing")
			}
		}
	}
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
	if bound == 0 && finops.IsAttestedZeroCost(match) && s.zeroCostAdmissionAllowed() {
		return 0, nil
	}
	// Non-zero-rate models (or zero-cost models when attested_zero_cost_admission=deny)
	// reserve at least 1 micro-dollar to exercise the budget admission path.
	return max(1, bound), nil
}

func (s *GatewayServer) reservationLeaseRenewInterval() time.Duration {
	if s != nil && s.budgetStats != nil && s.budgetStats.leaseRenewInterval > 0 {
		return s.budgetStats.leaseRenewInterval
	}
	return defaultReservationLeaseRenewInterval
}

// startReservationLeaseRenewer periodically extends active budget reservation
// leases while a budgeted request is in flight.
func (s *GatewayServer) startReservationLeaseRenewer(ctx context.Context, id *domain.IdentityContext, requestID string) func() {
	return s.startReservationLeaseRenewerWithDescriptors(ctx, id, nil, requestID)
}

func (s *GatewayServer) startReservationLeaseRenewerWithDescriptors(
	ctx context.Context,
	id *domain.IdentityContext,
	descriptors []domain.RateLimitDescriptor,
	requestID string,
) func() {
	hasLegacy := hasLegacyBudget(id)
	hasDesc := descriptorsHaveBudget(descriptors)
	if s == nil || s.limiter == nil || (!hasLegacy && !hasDesc) || requestID == "" {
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
	wg.Add(1)
	go func() {
		defer wg.Done()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-leaseCtx.Done():
				return
			case <-ticker.C:
				renewCtx, cancelRenew := context.WithTimeout(leaseCtx, defaultLeaseRenewCallTimeout)
				var err error
				if hasLegacy {
					err = s.limiter.RenewReservationLease(renewCtx, id, requestID, defaultReservationLeaseTTLSec)
				}
				if err == nil && hasDesc {
					err = s.limiter.RenewDescriptorLeases(renewCtx, orgID, descriptors, requestID, defaultReservationLeaseTTLSec)
				} else if hasDesc {
					_ = s.limiter.RenewDescriptorLeases(renewCtx, orgID, descriptors, requestID, defaultReservationLeaseTTLSec)
				}
				cancelRenew()
				if err != nil {
					if leaseCtx.Err() == nil {
						logger.Warn("Reservation lease renewal failed",
							slog.String("component", "budget"),
							slog.String("request_id", requestID),
							slog.String("error", err.Error()),
						)
					}
					continue
				}
				if s.budgetStats != nil {
					s.budgetStats.leaseRenewals.Add(1)
				}
			}
		}
	}()
	var stopOnce sync.Once
	return func() {
		stopOnce.Do(func() {
			cancelLease()
			wg.Wait()
		})
	}
}

func (s *GatewayServer) wrapBudgetRelease(ctx context.Context, id *domain.IdentityContext, requestID string, release func(int, int64)) func(actualTokens int, overrideCostMicros int64) {
	return s.wrapBudgetReleaseWithRenewerAndSettlement(id, requestID, requestID, s.startReservationLeaseRenewer(ctx, id, requestID), release)
}

func (s *GatewayServer) wrapBudgetReleaseWithRenewerAndSettlement(id *domain.IdentityContext, requestID, settlementID string, stopRenewer func(), release func(int, int64)) func(actualTokens int, overrideCostMicros int64) {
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
			if actualTokens >= 0 && overrideCostMicros >= 0 && s.spendWorker == nil && s.limiter != nil && id != nil {
				settleCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				defer cancel()
				_ = s.limiter.RecordSpendIncrementForUserEvent(settleCtx, settlementID, requestID, id.VirtualKeyID, id.TeamID, id.UserID, id.OrgID, overrideCostMicros)
			}
		})
	}
}

func mergeVerifiedBudgetModel(match **domain.GlobalModel, sawUnverified *bool, gm *domain.GlobalModel) {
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
		copyGM.ModalityPricingJSON = cloneModalityPricing(gm.ModalityPricingJSON)
		*match = &copyGM
		return
	}
	m := *match
	mergeModalityPricing(m, gm.ModalityPricingJSON)
	if gm.InputCostMicrosPer1M > m.InputCostMicrosPer1M {
		m.InputCostMicrosPer1M = gm.InputCostMicrosPer1M
	}
	if gm.CachedInputCostMicrosPer1M > m.CachedInputCostMicrosPer1M {
		m.CachedInputCostMicrosPer1M = gm.CachedInputCostMicrosPer1M
	}
	if gm.CacheWriteCostMicrosPer1M > m.CacheWriteCostMicrosPer1M {
		m.CacheWriteCostMicrosPer1M = gm.CacheWriteCostMicrosPer1M
	}
	if gm.OutputCostMicrosPer1M > m.OutputCostMicrosPer1M {
		m.OutputCostMicrosPer1M = gm.OutputCostMicrosPer1M
	}
	if gm.ReasoningCostMicrosPer1M > m.ReasoningCostMicrosPer1M {
		m.ReasoningCostMicrosPer1M = gm.ReasoningCostMicrosPer1M
	}
	if gm.ImageCostMicrosBase > m.ImageCostMicrosBase {
		m.ImageCostMicrosBase = gm.ImageCostMicrosBase
	}
	if gm.ImageCostMicrosHD > m.ImageCostMicrosHD {
		m.ImageCostMicrosHD = gm.ImageCostMicrosHD
	}
	if gm.AudioSTTCostMicrosPerSecond > m.AudioSTTCostMicrosPerSecond {
		m.AudioSTTCostMicrosPerSecond = gm.AudioSTTCostMicrosPerSecond
	}
	if gm.AudioTTSCostMicrosPer1KChars > m.AudioTTSCostMicrosPer1KChars {
		m.AudioTTSCostMicrosPer1KChars = gm.AudioTTSCostMicrosPer1KChars
	}
	if gm.MaxOutputTokens > m.MaxOutputTokens {
		m.MaxOutputTokens = gm.MaxOutputTokens
	}
}

func (s *GatewayServer) resolveMatchedVerifiedModel(ctx context.Context, orgID, model string) (*domain.GlobalModel, bool, error) {
	_, bareModel, canonicalID := config.ParseProviderModel(model)
	qualifiedProvider := domain.ProviderType("")
	qualified := false
	if slash := strings.IndexByte(model, '/'); slash > 0 && config.IsKnownProviderAlias(model[:slash]) {
		qualifiedProvider = config.NormalizeProvider(model[:slash])
		qualified = true
	}
	lookupProvider := domain.ProviderType("")
	if qualified {
		lookupProvider = qualifiedProvider
	}
	models, err := s.budgetModelCandidates(ctx, lookupProvider, model)
	if err != nil {
		return nil, false, err
	}
	var match *domain.GlobalModel
	var sawUnverified bool
	for _, gm := range models {
		if gm == nil {
			continue
		}
		isMatch := false
		if qualified {
			isMatch = config.NormalizeProvider(string(gm.Provider)) == qualifiedProvider && (gm.ID == canonicalID || gm.ID == model || (bareModel != "" && gm.ModelName == bareModel))
		} else {
			isMatch = gm.ID == model || gm.ID == canonicalID || gm.ModelName == model || (bareModel != "" && gm.ModelName == bareModel)
		}
		if isMatch {
			mergeVerifiedBudgetModel(&match, &sawUnverified, gm)
		}
	}
	// Resolve model-group aliases (e.g. "prod-image", "prod-tts") to their underlying
	// active deployment models so budgeted modality requests compute true upper-bound costs.
	if match == nil && !sawUnverified && orgID != "" && s.repo != nil {
		if mg, mgErr := s.repo.GetModelGroupByAlias(ctx, orgID, model); mgErr == nil && mg != nil {
			if deps, depErr := s.repo.ListDeploymentsByGroup(ctx, mg.ID); depErr == nil {
				for _, dep := range deps {
					if dep == nil || dep.Status == domain.DeploymentStatusDisabled {
						continue
					}
					gm := dep.GlobalModel
					if gm == nil && dep.GlobalModelID != "" {
						gm, _ = s.repo.GetGlobalModel(ctx, dep.GlobalModelID)
					}
					mergeVerifiedBudgetModel(&match, &sawUnverified, gm)
				}
			}
		}
	}
	return match, sawUnverified, nil
}

func cloneModalityPricing(src map[string]any) map[string]any {
	if len(src) == 0 {
		return nil
	}
	dst := make(map[string]any, len(src))
	for k, v := range src {
		dst[k] = v
	}
	return dst
}

func mergeModalityPricing(dst *domain.GlobalModel, src map[string]any) {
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
		return int64(v), true
	case int64:
		return v, true
	case float64:
		if v < 0 || v >= float64(int64(^uint64(0)>>1)) {
			return 0, false
		}
		return int64(math.Ceil(v)), true
	default:
		return 0, false
	}
}

func (s *GatewayServer) acquireModalityBudget(ctx context.Context, id *domain.IdentityContext, model string, rateTokens int, requestID string, estimator func(*domain.GlobalModel) (int64, bool)) (func(int, int64), error) {
	release, _, _, err := s.acquireModalityQuotaWithThrottle(ctx, id, model, rateTokens, requestID, estimator)
	return release, err
}

func (s *GatewayServer) acquireModalityBudgetWithHeaders(w http.ResponseWriter, ctx context.Context, id *domain.IdentityContext, model string, rateTokens int, requestID string, estimator func(*domain.GlobalModel) (int64, bool)) (func(int, int64), error) {
	release, meta, throttled, err := s.acquireModalityQuotaWithThrottle(ctx, id, model, rateTokens, requestID, estimator)
	if err != nil {
		return nil, err
	}
	applyBudgetPolicyHeaders(w, model, budgetPolicyAcquisition{
		RateLimitMeta: meta,
		Throttled:     throttled,
	})
	return release, nil
}

func (s *GatewayServer) acquireRequestQuotaWithBound(ctx context.Context, id *domain.IdentityContext, model string, rateTokens, budgetInputTokens, requestedOutput int, requestID string) (func(int), error) {
	releaseWithCost, err := s.acquireRequestQuotaWithCost(ctx, id, model, rateTokens, budgetInputTokens, requestedOutput, requestID)
	if err != nil {
		return nil, err
	}
	return func(tokens int) {
		releaseWithCost(tokens, -2)
	}, nil
}

func (s *GatewayServer) acquireRequestQuotaWithCost(ctx context.Context, id *domain.IdentityContext, model string, rateTokens, budgetInputTokens, requestedOutput int, requestID string) (func(actualTokens int, overrideCostMicros int64), error) {
	handle, _, _, err := s.acquireQuotaWithThrottle(ctx, id, model, rateTokens, budgetInputTokens, requestedOutput, requestID)
	if err != nil {
		return nil, err
	}
	return func(actualTokens int, overrideCostMicros int64) {
		if actualTokens < 0 {
			handle.Cancel()
			return
		}
		handle.Reconcile(actualTokens, 0, overrideCostMicros)
	}, nil
}

func (s *GatewayServer) acquireRequestQuotaWithUsage(ctx context.Context, id *domain.IdentityContext, model string, rateTokens, budgetInputTokens, requestedOutput int, requestID string) (func(actualInput, actualOutput int, overrideCostMicros int64), func(), error) {
	handle, _, _, err := s.acquireQuotaWithThrottle(ctx, id, model, rateTokens, budgetInputTokens, requestedOutput, requestID)
	if err != nil {
		return nil, nil, err
	}
	return handle.Reconcile, handle.Cancel, nil
}

func (s *GatewayServer) estimateInputCostMicros(orgID, model string, gm *domain.GlobalModel, inputTokens int) int64 {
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
	if s != nil && s.repo != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if cost, err := s.tokenBudgetUpperBound(ctx, orgID, model, inputTokens, -1); err == nil && cost >= 0 {
			return cost
		}
	}
	return 0
}

type postDispatchSettlement struct {
	idCtx                  *domain.IdentityContext
	reqID                  string
	traceID                string
	endpoint               string
	modality               domain.ModalityType
	requestedModel         string
	estTokens              int
	isStream               bool
	actualTokensReconciled bool
	firstProviderAttempt   func() *domain.Deployment
	meta                   *router.ExecutionMeta
	selectedDep            *domain.Deployment
	dispatchErr            error
	reqCtx                 context.Context
	releaseQuota           func(actualTokens int, overrideCostMicros int64)
	releaseUsage           func(actualInput, actualOutput int, overrideCostMicros int64)
	cancelQuota            func()
	streamAccounting       *streamAccountingTracker
	partialMu              sync.Mutex
	partialUsage           *domain.TokenUsage
	partialOutputRunes     int
}

func (p *postDispatchSettlement) trackDispatch(ctx context.Context) context.Context {
	ctx, p.firstProviderAttempt = router.TrackProviderDispatch(ctx)
	return ctx
}

func (p *postDispatchSettlement) recordPartialUsage(u *domain.TokenUsage) {
	if p == nil || u == nil {
		return
	}
	cp := *u
	p.partialMu.Lock()
	p.partialUsage = &cp
	p.partialMu.Unlock()
}

func (p *postDispatchSettlement) recordOutputChunk(chunk *domain.CanonicalStreamChunk) {
	if p == nil || chunk == nil {
		return
	}
	if p.streamAccounting != nil {
		p.streamAccounting.heartbeat()
	}
	if chunk.Usage != nil {
		p.recordPartialUsage(chunk.Usage)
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

func (p *postDispatchSettlement) effectivePartialUsage() domain.TokenUsage {
	if p == nil {
		return domain.TokenUsage{}
	}
	p.partialMu.Lock()
	u := p.partialUsage
	outRunes := p.partialOutputRunes
	p.partialMu.Unlock()

	usage := domain.TokenUsage{PromptTokens: p.estTokens}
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

func (s *GatewayServer) estimatePartialCostMicros(orgID, model string, gm *domain.GlobalModel, usage domain.TokenUsage) int64 {
	if gm != nil {
		if cost := finops.CalculateCostMicros(gm, usage); cost > 0 {
			return cost
		}
	}
	return s.estimateInputCostMicros(orgID, model, gm, usage.PromptTokens)
}

func (s *GatewayServer) settleQuotaOnReturn(p *postDispatchSettlement) {
	if p == nil || (p.releaseQuota == nil && p.releaseUsage == nil) || p.actualTokensReconciled {
		return
	}
	if p.firstProviderAttempt == nil || p.firstProviderAttempt() == nil {
		if p.streamAccounting != nil {
			_, _ = p.streamAccounting.Finish(nil, p.meta, streamAccountingStatusCode(p.reqCtx, p.dispatchErr), p.dispatchErr)
		}
		if p.cancelQuota != nil {
			p.cancelQuota()
		} else if p.releaseUsage != nil {
			p.releaseUsage(0, 0, 0)
		} else if p.releaseQuota != nil {
			p.releaseQuota(0, -1)
		}
		return
	}
	var gm *domain.GlobalModel
	var depID string
	var provider domain.ProviderType
	var pricingVer int
	resolvedModel := p.requestedModel
	dep := p.selectedDep
	if dep == nil {
		dep = p.firstProviderAttempt()
	}
	if p.meta != nil && p.meta.WinningDeployment != nil {
		dep = p.meta.WinningDeployment
	}
	if dep != nil {
		depID = dep.ID
		gm = dep.GlobalModel
		if gm != nil {
			provider = gm.Provider
			pricingVer = gm.PricingVersion
			if gm.ModelName != "" {
				resolvedModel = gm.ModelName
			}
		}
	}
	var orgID string
	if p.idCtx != nil {
		orgID = p.idCtx.OrgID
	}
	partialUsage := p.effectivePartialUsage()
	partialCostMicros := s.estimatePartialCostMicros(orgID, p.requestedModel, gm, partialUsage)
	extraAttempts := aggregateAdditionalBillableAttempts(p.meta)
	statusCode := streamAccountingStatusCode(p.reqCtx, p.dispatchErr)
	settlement := domain.StreamSettlement{Action: domain.StreamSettlementAlreadySettled}
	if p.streamAccounting != nil {
		settlement, _ = p.streamAccounting.Finish(&partialUsage, p.meta, statusCode, p.dispatchErr)
	}
	if p.releaseUsage != nil {
		p.releaseUsage(
			partialUsage.PromptTokens+extraAttempts.promptTokens,
			partialUsage.CompletionTokens+extraAttempts.completionTokens,
			partialCostMicros+extraAttempts.costMicros,
		)
	} else {
		p.releaseQuota(partialUsage.TotalTokens+extraAttempts.totalTokens, partialCostMicros+extraAttempts.costMicros)
	}
	if len(extraAttempts.items) > 0 {
		_ = s.persistAdditionalBillableAttempts(p.reqCtx, p.idCtx, p.reqID, p.traceID, p.endpoint, p.modality, p.requestedModel, p.isStream, extraAttempts)
	}

	if s != nil && s.spendWorker != nil && p.idCtx != nil {
		settleCtx := context.Background()
		if p.reqCtx != nil {
			settleCtx = context.WithoutCancel(p.reqCtx)
		}
		var cancel context.CancelFunc
		settleCtx, cancel = context.WithTimeout(settleCtx, 2*time.Second)
		defer cancel()

		var provenance string
		if gm != nil {
			provenance = gm.PricingProvenanceSource
		}
		var latMs, ttftMs int64
		var retries int
		var fb bool
		if p.meta != nil {
			latMs = p.meta.LatencyMs
			ttftMs = p.meta.TTFTMs
			retries = p.meta.RetryCount
			fb = p.meta.FallbackAttempted
		}
		settleEvent := enrichSpendEventFromContext(p.reqCtx, domain.SpendEvent{
			RequestID:               p.reqID,
			TraceID:                 p.traceID,
			OrgID:                   p.idCtx.OrgID,
			TeamID:                  p.idCtx.TeamID,
			UserID:                  p.idCtx.UserID,
			VirtualKeyID:            p.idCtx.VirtualKeyID,
			Endpoint:                p.endpoint,
			Modality:                p.modality,
			RequestedModel:          p.requestedModel,
			ResolvedModel:           resolvedModel,
			Provider:                provider,
			DeploymentID:            depID,
			PricingVersion:          pricingVer,
			PricingStatus:           domain.ResolvePricingStatus(gm),
			PricingProvenanceSource: provenance,
			Usage:                   partialUsage,
			CostMicros:              partialCostMicros,
			LatencyMs:               latMs,
			TTFTMs:                  ttftMs,
			StatusCode:              statusCode,
			IsStream:                p.isStream,
			FallbackAttempted:       fb,
			RetryCount:              retries,
			CreatedAt:               time.Now().UTC(),
		})
		if settleEvent.DeploymentBudgetResetPeriod == "" {
			if p.meta != nil && p.meta.WinningDeployment != nil {
				settleEvent.DeploymentBudgetResetPeriod = p.meta.WinningDeployment.BudgetResetPeriod
			} else if p.selectedDep != nil {
				settleEvent.DeploymentBudgetResetPeriod = p.selectedDep.BudgetResetPeriod
			}
		}
		if p.streamAccounting != nil {
			_ = s.recordStreamSettlement(settleCtx, settlement, settleEvent)
		} else {
			_ = s.spendWorker.Record(settleCtx, settleEvent)
		}
	}
}
