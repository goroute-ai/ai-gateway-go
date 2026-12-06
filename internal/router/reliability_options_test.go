package router

import (
	"context"
	"testing"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/adapter"
	"github.com/goroute-ai/ai-gateway-go/internal/auth"
	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/health"
	"github.com/goroute-ai/ai-gateway-go/internal/observability"
	"github.com/goroute-ai/ai-gateway-go/internal/ratelimit"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
	"go.opentelemetry.io/otel/trace/noop"
)

func TestNewReliabilityManagerWithOptions(t *testing.T) {
	t.Parallel()

	repo := storage.NewMemoryRepository()
	reg := adapter.NewRegistry()
	ir := NewIntelligentRouter(repo, config.RouterConfig{})
	lb := NewLoadBalancer(nil)
	rbac := auth.NewRBACEngine(repo)
	hm := health.NewMonitor(repo, reg, nil, time.Minute, 5*time.Second)
	col := observability.NewCollector()
	lim := ratelimit.NewLimiter(nil, 60, 300)
	aff := NewAffinityStoreFromRouterConfig(nil, config.RouterConfig{})
	depBud := NewDeploymentBudgetTracker(nil, DeploymentBudgetConfig{})
	sched := NewPrioritySchedulerWithConfig(SchedulerConfig{Enabled: true, MaxConcurrent: 8})
	prioLim := NewDynamicPriorityLimiter(nil, nil, DynamicPriorityConfig{Enabled: true})
	tracer := noop.NewTracerProvider().Tracer("test")

	quotaChecked := false
	lateRecorded := false

	rm := NewReliabilityManagerWithOptions(repo, reg, ir, lb, nil, rbac, nil, config.RouterConfig{}, ReliabilityOptions{
		HealthMonitor:           hm,
		Collector:               col,
		Tracer:                  tracer,
		CaptureContent:          true,
		CostCalculator:          func(*domain.GlobalModel, *domain.TokenUsage) int64 { return 42 },
		AffinityStore:           aff,
		DeploymentBudgetTracker: depBud,
		Limiter:                 lim,
		DynamicOnUpstream429:    true,
		Scheduler:               sched,
		PriorityCapacityLimiter: prioLim,
		DeploymentSlotTTLSec:    180,
		StreamFirstTokenTimeout: 12 * time.Second,
		StreamTotalTimeout:      90 * time.Second,
		RequireStreamDone:       true,
		FallbackQuotaChecker: func(context.Context, *domain.IdentityContext, string, int) error {
			quotaChecked = true
			return nil
		},
		LateHedgeUsageRecorder: func(context.Context, LateHedgeUsageEvent) {
			lateRecorded = true
		},
	})

	if rm.healthMon != hm || rm.collector != col || rm.tracer != tracer {
		t.Fatal("expected healthMon, collector, and tracer to be wired")
	}
	if !rm.shouldCaptureContent() {
		t.Fatal("expected captureContent=true")
	}
	if got := rm.calculateSpanCostMicros(&domain.Deployment{GlobalModel: &domain.GlobalModel{}}, &domain.TokenUsage{}); got != 42 {
		t.Fatalf("calculateSpanCostMicros = %d, want 42", got)
	}
	if rm.AffinityStore() != aff || rm.depBudgets != depBud || rm.limiter != lim || !rm.dynamic429 {
		t.Fatal("expected affinity, depBudgets, limiter, and dynamic429 to be wired")
	}
	if rm.scheduler != sched || rm.priorityLimiter != prioLim {
		t.Fatal("expected scheduler and priorityLimiter to be wired")
	}
	ft, tot, reqDone := rm.streamTimeouts()
	if ft != 12*time.Second || tot != 90*time.Second || !reqDone {
		t.Fatalf("streamTimeouts = (%v, %v, %v)", ft, tot, reqDone)
	}
	if err := rm.authorizeFallbackHop(context.Background(), &domain.IdentityContext{}, "gpt-4o", 10); err != nil {
		t.Fatalf("authorizeFallbackHop error: %v", err)
	}
	if !quotaChecked {
		t.Fatal("expected FallbackQuotaChecker to be invoked")
	}
	rm.getLateHedgeUsageRecorder()(context.Background(), LateHedgeUsageEvent{})
	if !lateRecorded {
		t.Fatal("expected LateHedgeUsageRecorder to be invoked")
	}
}
