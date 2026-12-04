package server

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

func TestAuthStartRateLimiter_HardBoundedLRUAndDegradedFallbackMetric(t *testing.T) {
	ctx := context.Background()
	const maxCap = 32
	const limitPerMin = 3

	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	limiter := newAuthStartRateLimiterWithCap(nil, limitPerMin, maxCap)
	limiter.now = func() time.Time { return now }

	// Flood 200 distinct IPs within the same minute; bucket map must never exceed maxCap.
	for i := range 200 {
		ip := fmt.Sprintf("198.51.100.%d", i)
		allowed, _ := limiter.allow(ctx, ip)
		if !allowed {
			t.Fatalf("first request from distinct IP %s should be allowed", ip)
		}
		if got := limiter.LocalBucketCount(); got > maxCap {
			t.Fatalf("local rate limit bucket map exceeded hard cap %d: got %d", maxCap, got)
		}
	}

	// Hot IP should still be accurately rate-limited.
	hotIP := "203.0.113.42"
	for i := range limitPerMin {
		if allowed, _ := limiter.allow(ctx, hotIP); !allowed {
			t.Fatalf("request %d for hot IP should be allowed", i+1)
		}
	}
	if allowed, retryAfter := limiter.allow(ctx, hotIP); allowed || retryAfter <= 0 {
		t.Fatalf("expected request %d for hot IP to be throttled with positive retryAfter, got allowed=%v retryAfter=%v", limitPerMin+1, allowed, retryAfter)
	}

	// Degraded Redis fallback must increment RedisFallbackCount and enforce the reduced per-pod degraded cap (max(1, limit/4)).
	mr := miniredis.RunT(t)
	rf := storage.NewRedisFabric(mr.Addr(), "", 0)
	defer rf.Client().Close()
	mr.Close() // Force Redis errors.

	redisLimiter := newAuthStartRateLimiterWithCap(rf, 8, 16)
	redisLimiter.now = func() time.Time { return now }

	if allowed, _ := redisLimiter.allow(ctx, "203.0.113.99"); !allowed {
		t.Fatal("first request on degraded Redis fallback should be allowed (degraded cap=2)")
	}
	if allowed, _ := redisLimiter.allow(ctx, "203.0.113.99"); !allowed {
		t.Fatal("second request on degraded Redis fallback should be allowed (degraded cap=2)")
	}
	if allowed, _ := redisLimiter.allow(ctx, "203.0.113.99"); allowed {
		t.Fatal("third request on degraded Redis fallback should be rate-limited at reduced degraded cap (2 vs full 8)")
	}
	if got := redisLimiter.RedisFallbackCount(); got != 3 {
		t.Fatalf("expected RedisFallbackCount == 3, got %d", got)
	}

	// Explicit fail-closed mode must reject immediately when Redis is unavailable.
	failClosedLimiter := newAuthStartRateLimiterWithOptions(rf, 30, 0, true, 16)
	failClosedLimiter.now = func() time.Time { return now }
	if allowed, retryAfter, unavailable := failClosedLimiter.allowWithStatus(ctx, "203.0.113.100"); allowed || !unavailable || retryAfter <= 0 {
		t.Fatalf("expected fail-closed limiter to deny with unavailable=true on Redis error, got allowed=%v unavailable=%v retryAfter=%v", allowed, unavailable, retryAfter)
	}
	if got := failClosedLimiter.RedisFallbackCount(); got != 1 {
		t.Fatalf("expected failClosedLimiter RedisFallbackCount == 1, got %d", got)
	}
}
