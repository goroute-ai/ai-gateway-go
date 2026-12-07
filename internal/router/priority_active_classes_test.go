package router

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

// TestActiveTenantRegistry_PerClassAdmission verifies admission counts are
// maintained in per-priority-class ZSETs (O(classes)) and that healthy Redis
// registrations never take the local full-map prune lock.
func TestActiveTenantRegistry_PerClassAdmission(t *testing.T) {
	mr := miniredis.RunT(t)
	fabric := storage.NewRedisFabric(mr.Addr(), "", 0)
	t.Cleanup(func() { _ = fabric.Client().Close() })

	reg := NewActiveTenantRegistry(fabric, 30*time.Second)
	reg.redisTimeout = 2 * time.Second
	now := time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC)
	reg.SetNowFunc(func() time.Time { return now })

	classes := []string{"critical", "high", "standard", "low"}
	const callers = 400
	counts := make(map[string]int, len(classes))
	for i := range callers {
		class := classes[i%len(classes)]
		counts[class]++
		if _, _, err := reg.Register(t.Context(), "org-classes", "gpt-4.1", fmt.Sprintf("team:%d", i), class); err != nil {
			t.Fatalf("Register caller %d: %v", i, err)
		}
	}

	total, byClass, err := reg.ActiveCounts(t.Context(), "org-classes", "gpt-4.1")
	if err != nil {
		t.Fatalf("ActiveCounts: %v", err)
	}
	if total != callers {
		t.Fatalf("total = %d, want %d", total, callers)
	}
	for _, class := range classes {
		if byClass[class] != counts[class] {
			t.Fatalf("byClass[%s] = %d, want %d", class, byClass[class], counts[class])
		}
		members, err := mr.ZMembers(activeCallerClassZSetKey("org-classes", "gpt-4.1", class))
		if err != nil {
			t.Fatalf("ZMembers %s: %v", class, err)
		}
		if len(members) != counts[class] {
			t.Fatalf("class %s zset has %d members, want %d", class, len(members), counts[class])
		}
	}

	reg.mu.Lock()
	localEntries := len(reg.entries)
	reg.mu.Unlock()
	if localEntries != 0 {
		t.Fatalf("healthy Redis registrations populated %d local maps; want zero local lock/prune work", localEntries)
	}

	// Deterministically advance both injected clock and miniredis TTL past the 30s window.
	now = now.Add(31 * time.Second)
	mr.FastForward(31 * time.Second)
	expiredTotal, _, err := reg.ActiveCounts(t.Context(), "org-classes", "gpt-4.1")
	if err != nil {
		t.Fatalf("ActiveCounts after TTL advance: %v", err)
	}
	if expiredTotal != 0 {
		t.Fatalf("expected 0 active callers after deterministic TTL expiry, got %d", expiredTotal)
	}
}

// TestActiveTenantRegistry_ClassCardinalityBound verifies attacker-controlled
// class names cannot grow the per-class fan-out without bound.
func TestActiveTenantRegistry_ClassCardinalityBound(t *testing.T) {
	mr := miniredis.RunT(t)
	fabric := storage.NewRedisFabric(mr.Addr(), "", 0)
	t.Cleanup(func() { _ = fabric.Client().Close() })

	reg := NewActiveTenantRegistry(fabric, 30*time.Second)
	reg.redisTimeout = 2 * time.Second
	ctx := context.Background()
	for i := range maxActivePriorityClasses + 10 {
		if _, _, err := reg.Register(ctx, "org-bound", "gpt-4.1", fmt.Sprintf("caller:%d", i), fmt.Sprintf("class-%d", i)); err != nil {
			t.Fatalf("Register %d: %v", i, err)
		}
	}
	classes, err := mr.SMembers(activeCallerClassSetKey("org-bound", "gpt-4.1"))
	if err != nil {
		t.Fatalf("SMembers: %v", err)
	}
	if len(classes) > maxActivePriorityClasses+1 {
		t.Fatalf("class set grew to %d entries; want <= %d (bounded classes + default overflow)", len(classes), maxActivePriorityClasses+1)
	}
}
