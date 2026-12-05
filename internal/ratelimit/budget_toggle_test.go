package ratelimit_test

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/ratelimit"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

func TestBudgetEnforcedWhileRateLimitsDisabled(t *testing.T) {
	mr := miniredis.RunT(t)
	fabric := storage.NewRedisFabric(mr.Addr(), "", 0)
	t.Cleanup(func() { _ = fabric.Client().Close() })

	limiter := ratelimit.NewLimiter(fabric, 60, 300)
	limiter.SetEnabled(false)

	idCtx := &domain.IdentityContext{
		VirtualKeyID:       "vk-budget-toggle",
		OrgID:              "org-budget-toggle",
		KeyMaxBudgetMicros: 10_000,
	}
	rateOnly := &domain.IdentityContext{
		VirtualKeyID: "vk-rate-toggle",
		OrgID:        "org-rate-toggle",
		KeyRPMLimit:  1,
	}

	for i := 0; i < 5; i++ {
		rel, err := limiter.Acquire(context.Background(), rateOnly, 10)
		if err != nil {
			t.Fatalf("rate limits must be bypassed when disabled, call %d: %v", i, err)
		}
		rel(10)
	}

	rel, err := limiter.AcquireWithBudget(context.Background(), idCtx, 10, 6_000, "req-budget-1")
	if err != nil {
		t.Fatalf("reservation within budget failed: %v", err)
	}
	rel(10, 6_000)

	_, err = limiter.AcquireWithBudget(context.Background(), idCtx, 10, 6_000, "req-budget-2")
	var gwErr *domain.GatewayError
	if !errors.As(err, &gwErr) || gwErr.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("budget must remain enforced when rate limits are disabled, got %v", err)
	}
}

func TestWindowSecondsControlsBucketWidth(t *testing.T) {
	mr := miniredis.RunT(t)
	base := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	mr.SetTime(base)
	fabric := storage.NewRedisFabric(mr.Addr(), "", 0)
	t.Cleanup(func() { _ = fabric.Client().Close() })

	limiter := ratelimit.NewLimiter(fabric, 10, 300)
	limiter.SetNowFunc(func() time.Time { return base })

	idCtx := &domain.IdentityContext{
		VirtualKeyID: "vk-window",
		OrgID:        "org-window",
		KeyRPMLimit:  1,
	}

	rel, err := limiter.Acquire(context.Background(), idCtx, 1)
	if err != nil {
		t.Fatalf("first acquire failed: %v", err)
	}
	rel(1)

	// Within the same 10s bucket the RPM limit must reject.
	if _, err := limiter.Acquire(context.Background(), idCtx, 1); err == nil {
		t.Fatal("expected RPM rejection within the same 10s bucket")
	}

	// Advancing past the 10s boundary must open a fresh bucket.
	limiter.SetNowFunc(func() time.Time { return base.Add(11 * time.Second) })
	mr.SetTime(base.Add(11 * time.Second))
	rel2, err := limiter.Acquire(context.Background(), idCtx, 1)
	if err != nil {
		t.Fatalf("expected fresh bucket after window_seconds=10 rollover: %v", err)
	}
	rel2(1)
}

func TestRollbackDescriptorAcquireReleasesRPMAndBudget(t *testing.T) {
	mr := miniredis.RunT(t)
	fixedNow := time.Date(2026, 12, 5, 11, 22, 30, 0, time.UTC)
	mr.SetTime(fixedNow)
	fabric := storage.NewRedisFabric(mr.Addr(), "", 0)
	t.Cleanup(func() { _ = fabric.Close() })
	limiter := ratelimit.NewLimiter(fabric, 60, 300)
	limiter.SetNowFunc(func() time.Time { return fixedNow })
	ctx := context.Background()
	orgID := "org-rollback"
	descs := []domain.RateLimitDescriptor{{
		ScopeType:       domain.QuotaScopeModelPerKey,
		ScopeID:         "vk-rollback",
		ModelPattern:    "gpt-4o-mini",
		RPMLimit:        1,
		RPDLimit:        1,
		MaxBudgetMicros: 1_000,
	}}

	if _, err := limiter.AcquireDescriptors(ctx, orgID, "fallback-1", 10, 0, 500, descs); err != nil {
		t.Fatalf("first preflight acquire failed: %v", err)
	}
	if err := limiter.RollbackDescriptorAcquire(ctx, orgID, "fallback-1", 10, 0, descs); err != nil {
		t.Fatalf("rollback failed: %v", err)
	}
	if _, err := limiter.AcquireDescriptors(ctx, orgID, "fallback-2", 10, 0, 500, descs); err != nil {
		t.Fatalf("second preflight acquire after rollback failed (counter leak): %v", err)
	}
}
