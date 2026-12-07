package ratelimit

import (
	"context"
	"testing"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

func TestNewLimiterWithDeps(t *testing.T) {
	t.Parallel()

	enabled := false
	fixedNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	observerCalled := false
	loaderCalled := false
	repo := storage.NewMemoryRepository()

	lim := NewLimiterWithDeps(LimiterDeps{
		WindowSeconds:           120,
		ConcurrencyTTLSec:       450,
		Enabled:                 &enabled,
		FallbackToLocalOnOutage: true,
		DefaultEstimatedTPM:     777,
		RedisTimeout:            250 * time.Millisecond,
		GlobalRPMLimit:          100,
		GlobalTPMLimit:          50000,
		GlobalMaxConcurrent:     32,
		QuotaRecoveryMode:       QuotaRecoveryModeAll,
		QuotaRecoveryRepo:       repo,
		QuotaRecoveryObserver: func(context.Context, bool) {
			observerCalled = true
		},
		BudgetSpendEpochRepo: repo,
		RollingWindowLoader: func(context.Context, string, domain.RateLimitDescriptor, time.Time) ([]domain.RollingSpendEntry, error) {
			loaderCalled = true
			return nil, nil
		},
		NowFunc: func() time.Time { return fixedNow },
	})

	if lim.windowSec != 120 || lim.concTTLSec != 450 {
		t.Fatalf("windowSec/concTTLSec = %d/%d, want 120/450", lim.windowSec, lim.concTTLSec)
	}
	if lim.enabled {
		t.Fatal("expected enabled=false from explicit pointer")
	}
	if !lim.fallbackToLocalOnOutage {
		t.Fatal("expected fallbackToLocalOnOutage=true")
	}
	if lim.defaultEstimatedTPM != 777 || lim.redisTimeout != 250*time.Millisecond {
		t.Fatalf("defaultEstimatedTPM/redisTimeout = %d/%v", lim.defaultEstimatedTPM, lim.redisTimeout)
	}
	if lim.globalRPM != 100 || lim.globalTPM != 50000 || lim.globalMaxConc != 32 {
		t.Fatalf("global limits = %d/%d/%d, want 100/50000/32", lim.globalRPM, lim.globalTPM, lim.globalMaxConc)
	}
	if lim.quotaRecoveryMode != QuotaRecoveryModeAll {
		t.Fatalf("quotaRecoveryMode = %q, want %q", lim.quotaRecoveryMode, QuotaRecoveryModeAll)
	}
	if lim.recoveryRepo != repo || lim.budgetEpochRepo != repo {
		t.Fatal("expected recoveryRepo and budgetEpochRepo to be wired")
	}
	if !lim.nowUTC().Equal(fixedNow) {
		t.Fatalf("nowUTC() = %v, want %v", lim.nowUTC(), fixedNow)
	}
	lim.observeQuotaRecovery(context.Background(), true)
	if !observerCalled {
		t.Fatal("expected recoveryObserver to be invoked")
	}
	if _, err := lim.rollingLoader(context.Background(), "org-1", domain.RateLimitDescriptor{}, fixedNow); err != nil {
		t.Fatalf("rollingLoader error: %v", err)
	}
	if !loaderCalled {
		t.Fatal("expected rollingLoader to be wired")
	}
}

func TestNewLimiterWithDepsDefaults(t *testing.T) {
	t.Parallel()

	def := NewLimiterWithDeps(LimiterDeps{})
	if def.windowSec != 60 || def.concTTLSec != 300 || !def.enabled || def.quotaRecoveryMode != QuotaRecoveryModeMultiStage {
		t.Fatalf("unexpected defaults: window=%d conc=%d enabled=%v mode=%q", def.windowSec, def.concTTLSec, def.enabled, def.quotaRecoveryMode)
	}
}
