package router

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

func TestDeploymentBudgetProviderPeriodStaysMonthlyForDailyDeployment(t *testing.T) {
	mr := miniredis.RunT(t)
	fabric := storage.NewRedisFabric(mr.Addr(), "", 0)
	t.Cleanup(func() { _ = fabric.Close() })

	now := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	tracker := NewDeploymentBudgetTracker(fabric)
	tracker.nowFn = func() time.Time { return now }

	if err := tracker.RecordSpendEvent(context.Background(), domain.SpendEvent{ID: "evt-daily", OrgID: "org-1", DeploymentID: "dep-1", Provider: domain.ProviderOpenAI, DeploymentBudgetResetPeriod: "daily", CostMicros: 500, CreatedAt: now}); err != nil {
		t.Fatalf("RecordSpendEvent: %v", err)
	}

	depBucket, _ := PeriodBucket("daily", now)
	providerBucket, _ := PeriodBucket("", now)
	if depBucket == providerBucket {
		t.Fatalf("daily deployment bucket unexpectedly equals provider monthly bucket %q", depBucket)
	}
	if got, err := mr.Get(DeploymentBudgetKey("org-1", "dep-1", depBucket)); err != nil || got != "500" {
		t.Fatalf("deployment spend = %q, err=%v; want 500 in %q", got, err, depBucket)
	}
	if got, err := mr.Get(ProviderBudgetKey("org-1", "openai", providerBucket)); err != nil || got != "500" {
		t.Fatalf("provider spend = %q, err=%v; want 500 in %q", got, err, providerBucket)
	}
}

func TestDeploymentBudgetEventReceiptDeduplicatesReplay(t *testing.T) {
	mr := miniredis.RunT(t)
	fabric := storage.NewRedisFabric(mr.Addr(), "", 0)
	t.Cleanup(func() { _ = fabric.Close() })
	tracker := NewDeploymentBudgetTracker(fabric)

	for i := 0; i < 2; i++ {
		if err := tracker.RecordSpendEvent(context.Background(), domain.SpendEvent{ID: "same-event", OrgID: "org", DeploymentID: "dep", Provider: domain.ProviderOpenAI, DeploymentBudgetResetPeriod: "never", CostMicros: 100}); err != nil {
			t.Fatalf("RecordSpendEvent: %v", err)
		}
	}
	if got, err := mr.Get(DeploymentBudgetKey("org", "dep", "never")); err != nil || got != "100" {
		t.Fatalf("deployment spend = %q, err=%v; want 100", got, err)
	}
	providerBucket, _ := PeriodBucket("", time.Now())
	if got, err := mr.Get(ProviderBudgetKey("org", "openai", providerBucket)); err != nil || got != "100" {
		t.Fatalf("provider spend = %q, err=%v; want 100", got, err)
	}
}

func TestDeploymentBudgetReceiptRecoversAfterRedisFailure(t *testing.T) {
	mr := miniredis.RunT(t)
	fabric := storage.NewRedisFabric(mr.Addr(), "", 0)
	t.Cleanup(func() { _ = fabric.Close() })
	tracker := NewDeploymentBudgetTracker(fabric)

	mr.Close()
	if err := tracker.RecordSpendEvent(context.Background(), domain.SpendEvent{ID: "recover-event", OrgID: "org", DeploymentID: "dep", Provider: domain.ProviderOpenAI, DeploymentBudgetResetPeriod: "never", CostMicros: 100}); err == nil {
		t.Fatal("expected Redis failure")
	}
	if err := mr.Restart(); err != nil {
		t.Fatalf("restart Redis: %v", err)
	}
	for i := 0; i < 2; i++ {
		if err := tracker.RecordSpendEvent(context.Background(), domain.SpendEvent{ID: "recover-event", OrgID: "org", DeploymentID: "dep", Provider: domain.ProviderOpenAI, DeploymentBudgetResetPeriod: "never", CostMicros: 100}); err != nil {
			t.Fatalf("recovery RecordSpendEvent: %v", err)
		}
	}
	if got, err := mr.Get(DeploymentBudgetKey("org", "dep", "never")); err != nil || got != "100" {
		t.Fatalf("deployment spend = %q, err=%v; want 100", got, err)
	}
}

func TestDeploymentBudgetReceiptsRemainBounded(t *testing.T) {
	tracker := NewDeploymentBudgetTracker(nil, DeploymentBudgetConfig{MaxLocalKeys: 8})
	ctx := context.Background()
	for i := 0; i < 500; i++ {
		if err := tracker.RecordSpendEvent(ctx, domain.SpendEvent{ID: fmt.Sprintf("evt-%d", i), OrgID: "org-bound", DeploymentID: "dep-1", Provider: domain.ProviderOpenAI, DeploymentBudgetResetPeriod: "daily", CostMicros: 10}); err != nil {
			t.Fatal(err)
		}
	}
	if got := tracker.localReceiptCount(); got > 8 {
		t.Fatalf("local receipt cache grew to %d, want <= 8", got)
	}
}

func TestDeploymentBudgetForgetDeploymentPeriod(t *testing.T) {
	tracker := NewDeploymentBudgetTracker(nil)
	tracker.rememberDepPeriod("dep-1", "daily")
	if got := tracker.lookupDepPeriod("dep-1"); got != "daily" {
		t.Fatalf("cached period = %q, want daily", got)
	}
	tracker.ForgetDeploymentPeriod("dep-1")
	if got := tracker.lookupDepPeriod("dep-1"); got != "" {
		t.Fatalf("cached period after forget = %q, want empty", got)
	}
}
