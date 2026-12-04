package ratelimit

import (
	"context"
	"fmt"
	"strconv"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

// TestRolling24hBucketsCollapseHistoricalEvents verifies that 100k historical
// spend events hydrate into at most 288 five-minute bucket fields (the SQL
// GROUP BY contract) and that Lua admission reads only those fields.
func TestRolling24hBucketsCollapseHistoricalEvents(t *testing.T) {
	ctx := context.Background()
	mr := miniredis.RunT(t)
	fabric := storage.NewRedisFabric(mr.Addr(), "", 0)
	t.Cleanup(func() { _ = fabric.Client().Close() })

	lim := NewLimiter(fabric, 60, 60)
	lim.SetRedisTimeout(2 * time.Second)
	now := time.Date(2026, 11, 19, 6, 0, 0, 0, time.UTC)
	lim.SetNowFunc(func() time.Time { return now })

	const events = 100_000
	currentBucket := now.Unix() / 300
	aggregated := make(map[int64]int64)
	for i := range events {
		// Emulate the SQL GROUP BY hydration: 100k events spread across 288 buckets.
		bucket := currentBucket - int64(i%288)
		aggregated[bucket]++
	}
	history := make([]domain.RollingSpendEntry, 0, len(aggregated))
	for bucket, amount := range aggregated {
		history = append(history, domain.RollingSpendEntry{
			ID:           fmt.Sprintf("bucket:%d", bucket),
			TimestampMs:  bucket * 300 * 1000,
			AmountMicros: amount,
		})
	}
	if len(history) > 288 {
		t.Fatalf("hydration returned %d entries, want <= 288", len(history))
	}
	lim.SetRollingWindowLoader(func(context.Context, string, domain.RateLimitDescriptor, time.Time) ([]domain.RollingSpendEntry, error) {
		return history, nil
	})

	desc := domain.RateLimitDescriptor{
		ScopeType:       domain.QuotaScopeKey,
		ScopeID:         "vk-scale",
		WindowType:      domain.BudgetWindowRolling24h,
		MaxBudgetMicros: 1_000_000,
	}
	release, err := lim.AcquireDescriptors(ctx, "org-scale", "req-scale", 1, 1, 1, []domain.RateLimitDescriptor{desc})
	if err != nil {
		t.Fatalf("AcquireDescriptors: %v", err)
	}
	release(-1, -1, -1)

	keys := buildDescriptorKeySet("org-scale", desc, now.Unix()/60, now.Format("20060102"))
	fields, err := mr.HKeys(keys.r24hBuckets)
	if err != nil {
		t.Fatalf("HKeys: %v", err)
	}
	if len(fields) > 289 {
		t.Fatalf("rolling bucket hash has %d fields, want <= 289 (288 buckets + init sentinel)", len(fields))
	}

	var total int64
	for _, field := range fields {
		if field == "__init__" {
			continue
		}
		total += parseTestInt64(mr.HGet(keys.r24hBuckets, field))
	}
	if total != events {
		t.Fatalf("bucket total = %d, want %d collapsed micro-dollars", total, events)
	}
}

// TestRolling24hBucketsMatchBucketAlignedHydration verifies the Lua admission
// window matches the bucket-aligned SQL GROUP BY hydration range.
func TestRolling24hBucketsMatchBucketAlignedHydration(t *testing.T) {
	ctx := context.Background()
	mr := miniredis.RunT(t)
	fabric := storage.NewRedisFabric(mr.Addr(), "", 0)
	t.Cleanup(func() { _ = fabric.Client().Close() })

	lim := NewLimiter(fabric, 60, 60)
	lim.SetRedisTimeout(2 * time.Second)
	now := time.Date(2026, 11, 19, 6, 0, 0, 0, time.UTC)
	lim.SetNowFunc(func() time.Time { return now })

	currentBucket := now.Unix() / 300
	var history []domain.RollingSpendEntry
	var want int64
	for i := range int64(290) {
		bucket := currentBucket - i
		amount := 100 + i
		// Only buckets >= currentBucket-287 belong to the admission window.
		if bucket >= currentBucket-287 {
			want += amount
		}
		history = append(history, domain.RollingSpendEntry{
			ID:           fmt.Sprintf("bucket:%d", bucket),
			TimestampMs:  bucket * 300 * 1000,
			AmountMicros: amount,
		})
	}
	lim.SetRollingWindowLoader(func(context.Context, string, domain.RateLimitDescriptor, time.Time) ([]domain.RollingSpendEntry, error) {
		return history, nil
	})

	desc := domain.RateLimitDescriptor{
		ScopeType:       domain.QuotaScopeKey,
		ScopeID:         "vk-align",
		WindowType:      domain.BudgetWindowRolling24h,
		MaxBudgetMicros: want + 1,
	}
	release, err := lim.AcquireDescriptors(ctx, "org-align", "req-align", 1, 1, 1, []domain.RateLimitDescriptor{desc})
	if err != nil {
		t.Fatalf("AcquireDescriptors: %v", err)
	}
	release(-1, -1, -1)

	// A reservation that would exceed the bucket-aligned window must be rejected.
	if _, err := lim.AcquireDescriptors(ctx, "org-align", "req-align-over", 1, 1, 2, []domain.RateLimitDescriptor{desc}); err == nil {
		t.Fatalf("expected admission to reject once the %d-micro bucket window is exhausted", want)
	}
}

// BenchmarkRolling24hBucketAdmission measures warm admission with 288 populated
// five-minute buckets. It is intentionally independent of historical event count.
func BenchmarkRolling24hBucketAdmission(b *testing.B) {
	mr := miniredis.RunT(b)
	fabric := storage.NewRedisFabric(mr.Addr(), "", 0)
	b.Cleanup(func() { _ = fabric.Client().Close() })

	lim := NewLimiter(fabric, 60, 60)
	lim.SetRedisTimeout(2 * time.Second)
	now := time.Date(2026, 11, 19, 6, 0, 0, 0, time.UTC)
	lim.SetNowFunc(func() time.Time { return now })
	desc := domain.RateLimitDescriptor{
		ScopeType:       domain.QuotaScopeKey,
		ScopeID:         "vk-bench",
		WindowType:      domain.BudgetWindowRolling24h,
		MaxBudgetMicros: 1 << 40,
	}
	keys := buildDescriptorKeySet("org-bench", desc, now.Unix()/60, now.Format("20060102"))
	currentBucket := now.Unix() / 300
	for i := range int64(288) {
		mr.HSet(keys.r24hBuckets, strconv.FormatInt(currentBucket-i, 10), "1")
	}
	mr.HSet(keys.r24hBuckets, "__init__", "1")

	b.ResetTimer()
	for i := range b.N {
		release, err := lim.AcquireDescriptors(context.Background(), "org-bench", fmt.Sprintf("req-%d", i), 1, 1, 1, []domain.RateLimitDescriptor{desc})
		if err != nil {
			b.Fatalf("AcquireDescriptors: %v", err)
		}
		release(-1, -1, -1)
	}
}

func parseTestInt64(raw string) int64 {
	var n int64
	_, _ = fmt.Sscan(raw, &n)
	return n
}
