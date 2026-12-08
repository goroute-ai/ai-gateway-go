package router

import (
	"context"
	"time"
)

const (
	// defaultMapEvictionInterval is how often long-lived router maps are swept
	// for entities that were deleted or have been inactive beyond their TTL.
	defaultMapEvictionInterval = 5 * time.Minute
	// defaultRouterTelemetryTTL bounds idle per-deployment load-balancer telemetry.
	defaultRouterTelemetryTTL = 15 * time.Minute
	// defaultFailureRateStateTTL bounds idle process-local failure windows.
	defaultFailureRateStateTTL = 2 * defaultFailureRateWindow
	// defaultCooldownStateTTL bounds recovered/expired circuit-breaker state.
	defaultCooldownStateTTL = 15 * time.Minute
)

// StartMapEviction starts the periodic bounded cleanup sweep for long-lived
// router maps. The loop exits when ctx is canceled or Close is called.
func (rm *ReliabilityManager) StartMapEviction(ctx context.Context) {
	if rm == nil || ctx == nil {
		return
	}
	rm.evictionMu.Lock()
	if rm.evictionClosed {
		rm.evictionMu.Unlock()
		return
	}
	if rm.evictionCancel != nil {
		rm.evictionCancel()
	}
	evictCtx, cancel := context.WithCancel(ctx)
	rm.evictionCancel = cancel
	rm.evictionWG.Add(1)
	rm.evictionMu.Unlock()

	go func() {
		defer rm.evictionWG.Done()
		defer cancel()
		ticker := time.NewTicker(defaultMapEvictionInterval)
		defer ticker.Stop()
		for {
			select {
			case <-evictCtx.Done():
				return
			case <-ticker.C:
				rm.PruneTelemetryMaps(evictCtx)
			}
		}
	}()
}

func (rm *ReliabilityManager) stopMapEviction() {
	rm.evictionMu.Lock()
	rm.evictionClosed = true
	cancel := rm.evictionCancel
	rm.evictionCancel = nil
	rm.evictionMu.Unlock()
	if cancel != nil {
		cancel()
	}
	rm.evictionWG.Wait()
}

// EvictDeployment removes every process-local cache keyed by depID across the
// load balancer, failure-rate tracker, circuit breaker, and PTU fallback store.
func (rm *ReliabilityManager) EvictDeployment(depID string) {
	if rm == nil || depID == "" {
		return
	}
	rm.mu.Lock()
	delete(rm.cooldowns, depID)
	delete(rm.failureHints, depID)
	rm.mu.Unlock()

	if rm.loadBalancer != nil {
		rm.loadBalancer.EvictDeployment(depID)
	}
	if rm.failureRates != nil {
		rm.failureRates.EvictDeployment(depID)
	}
	if dpl := rm.getPriorityCapacityLimiter(); dpl != nil {
		dpl.EvictDeployment(depID)
	}
}

// EvictGroup removes process-local caches keyed by model group.
func (rm *ReliabilityManager) EvictGroup(groupID string) {
	if rm == nil || groupID == "" {
		return
	}
	if rm.loadBalancer != nil {
		rm.loadBalancer.EvictGroup(groupID)
	}
}

// PruneTelemetryMaps performs one bounded cleanup pass over the process-local
// router maps using the active routing snapshot as the source of truth.
func (rm *ReliabilityManager) PruneTelemetryMaps(ctx context.Context) {
	if rm == nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	now := time.Now()
	var active map[string]struct{}
	var groups map[string]struct{}
	if rm.repo != nil {
		if deps, err := rm.repo.ListAllDeployments(ctx); err == nil {
			active = make(map[string]struct{}, len(deps))
			groups = make(map[string]struct{})
			for _, dep := range deps {
				if dep == nil {
					continue
				}
				active[dep.ID] = struct{}{}
				if dep.ModelGroupID != "" {
					groups[dep.ModelGroupID] = struct{}{}
				}
			}
		}
	}
	if rm.loadBalancer != nil {
		rm.loadBalancer.PruneTelemetry(active, defaultRouterTelemetryTTL, now)
		if len(groups) > 0 {
			rm.loadBalancer.PruneRoundRobin(groups)
		}
	}
	if rm.failureRates != nil {
		rm.failureRates.PruneStale(now, defaultFailureRateStateTTL)
	}
	rm.pruneCooldowns(now, defaultCooldownStateTTL)
	if dpl := rm.getPriorityCapacityLimiter(); dpl != nil {
		dpl.CleanupExpiredBuckets(now)
	}
}

func (rm *ReliabilityManager) pruneCooldowns(now time.Time, ttl time.Duration) int {
	if rm == nil || ttl <= 0 {
		return 0
	}
	removed := 0
	rm.mu.Lock()
	for depID, st := range rm.cooldowns {
		if st == nil {
			delete(rm.cooldowns, depID)
			removed++
			continue
		}
		if st.halfOpenProbeInFlight {
			continue
		}
		if !st.tripped {
			if now.Sub(st.windowStart) > ttl {
				delete(rm.cooldowns, depID)
				removed++
			}
			continue
		}
		// Retain an elapsed cooldown briefly so HALF_OPEN probe gating still
		// applies, then evict entries that never recover.
		if now.After(st.cooldownUntil.Add(ttl)) {
			delete(rm.cooldowns, depID)
			removed++
		}
	}
	for depID, hintedAt := range rm.failureHints {
		if now.Sub(hintedAt) > failureHintTTL {
			delete(rm.failureHints, depID)
		}
	}
	rm.mu.Unlock()
	return removed
}
