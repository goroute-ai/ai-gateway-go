package router

import (
	"context"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

func TestRouterMapEvictionSoak(t *testing.T) {
	now := time.Now()
	repo := storage.NewMemoryRepository()
	activeDep := &domain.Deployment{
		ID:           "dep-active",
		ModelGroupID: "group-active",
		Status:       domain.DeploymentStatusActive,
	}
	if err := repo.CreateDeployment(context.Background(), activeDep); err != nil {
		t.Fatalf("CreateDeployment: %v", err)
	}

	lb := NewLoadBalancer(nil)
	ft := newFailureRateTracker(nil)
	dpl := NewDynamicPriorityLimiter(nil, nil)
	rm := &ReliabilityManager{
		repo:            repo,
		loadBalancer:    lb,
		failureRates:    ft,
		priorityLimiter: dpl,
		cooldowns:       make(map[string]*cooldownState),
		failureHints:    make(map[string]time.Time),
	}

	lb.metrics["dep-active"] = &deploymentTelemetry{lastAccess: now}
	lb.rrCounters.Store("group-active", &atomic.Uint64{})
	ft.local["dep-active"] = &localFailureWindow{windowStart: now}
	rm.cooldowns["dep-active"] = &cooldownState{tripped: true, cooldownUntil: now.Add(time.Minute)}

	oldBucket := dpl.windowBucket(now) - 120
	currentBucket := dpl.windowBucket(now)
	dpl.localPriorityUsage["caller-old"] = &localWindowCounter{bucket: oldBucket}
	dpl.localPriorityUsage["caller-current"] = &localWindowCounter{bucket: currentBucket}
	dpl.localPTUUsage[PTUTeamRPMKey("org-1", "dep-active", "team-1", currentBucket)] = &localWindowCounter{bucket: currentBucket}

	for i := 0; i < 5000; i++ {
		depID := fmt.Sprintf("dep-%05d", i)
		groupID := fmt.Sprintf("group-%05d", i)
		lb.metrics[depID] = &deploymentTelemetry{lastAccess: now.Add(-time.Hour)}
		lb.rrCounters.Store(groupID, &atomic.Uint64{})
		ft.local[depID] = &localFailureWindow{windowStart: now.Add(-time.Hour)}
		rm.cooldowns[depID] = &cooldownState{tripped: true, cooldownUntil: now.Add(-2 * time.Hour)}
		rm.failureHints[depID] = now.Add(-time.Hour)
		dpl.localPriorityUsage[fmt.Sprintf("caller-%05d", i)] = &localWindowCounter{bucket: oldBucket}
		dpl.localPTUUsage[PTUTeamRPMKey("org-1", depID, "team-1", oldBucket)] = &localWindowCounter{bucket: oldBucket}
	}

	rm.EvictDeployment("dep-00000")
	if _, ok := lb.metrics["dep-00000"]; ok {
		t.Fatal("EvictDeployment did not remove load-balancer telemetry")
	}
	if _, ok := ft.local["dep-00000"]; ok {
		t.Fatal("EvictDeployment did not remove failure-rate state")
	}

	dpl.localPTUUsage[PTUTeamRPMKey("org-1", "dep-evict", "team-1", currentBucket)] = &localWindowCounter{bucket: currentBucket}
	dpl.EvictDeployment("dep-evict")
	for key := range dpl.localPTUUsage {
		if key == PTUTeamRPMKey("org-1", "dep-evict", "team-1", currentBucket) {
			t.Fatal("EvictDeployment did not remove PTU fallback counters")
		}
	}

	rm.PruneTelemetryMaps(context.Background())

	if got := len(lb.metrics); got > 1 {
		t.Fatalf("load-balancer metrics retained %d entries, want <= 1 active", got)
	}
	rrCount := 0
	lb.rrCounters.Range(func(_, _ any) bool {
		rrCount++
		return true
	})
	if rrCount > 1 {
		t.Fatalf("round-robin counters retained %d entries, want <= 1 active", rrCount)
	}
	if got := len(ft.local); got > 1 {
		t.Fatalf("failure-rate tracker retained %d entries, want <= 1 active", got)
	}
	if got := len(rm.cooldowns); got > 1 {
		t.Fatalf("cooldowns retained %d entries, want <= 1 active", got)
	}
	if got := len(rm.failureHints); got != 0 {
		t.Fatalf("failure hints retained %d entries, want 0", got)
	}
	if _, ok := dpl.localPriorityUsage["caller-old"]; ok {
		t.Fatal("expired priority bucket was not evicted")
	}
	if _, ok := dpl.localPriorityUsage["caller-current"]; !ok {
		t.Fatal("current priority bucket must be retained")
	}
	for key, counter := range dpl.localPTUUsage {
		if counter.bucket < currentBucket-2 {
			t.Fatalf("expired PTU bucket %q was not evicted", key)
		}
	}
}

func TestCooldownPruneRetainsHalfOpenGate(t *testing.T) {
	now := time.Now()
	rm := &ReliabilityManager{
		cooldowns:    make(map[string]*cooldownState),
		failureHints: make(map[string]time.Time),
	}
	rm.cooldowns["elapsed"] = &cooldownState{tripped: true, cooldownUntil: now.Add(-time.Minute)}
	rm.cooldowns["stale"] = &cooldownState{tripped: true, cooldownUntil: now.Add(-time.Hour)}
	rm.cooldowns["probing"] = &cooldownState{tripped: true, halfOpenProbeInFlight: true, cooldownUntil: now.Add(-time.Hour)}

	rm.pruneCooldowns(now, 15*time.Minute)
	if _, ok := rm.cooldowns["elapsed"]; !ok {
		t.Fatal("elapsed cooldown must be retained briefly for HALF_OPEN gating")
	}
	if _, ok := rm.cooldowns["stale"]; ok {
		t.Fatal("stale tripped cooldown was not evicted")
	}
	if _, ok := rm.cooldowns["probing"]; !ok {
		t.Fatal("cooldown with an in-flight HALF_OPEN probe must be retained")
	}
}
