package server

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/alicebob/miniredis/v2"
	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/ratelimit"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

func newA2ABudgetTestServer(t *testing.T, admissionMode string) (*GatewayServer, *ratelimit.Limiter) {
	t.Helper()
	mr := miniredis.RunT(t)
	fabric := storage.NewRedisFabric(mr.Addr(), "", 0)
	t.Cleanup(func() { _ = fabric.Client().Close() })
	limiter := ratelimit.NewLimiter(fabric, 60, 300)
	cfg := config.Default()
	cfg.FinOps.AttestedZeroCostAdmission = admissionMode
	return &GatewayServer{cfg: cfg, limiter: limiter}, limiter
}

func TestA2AUnattestedZeroCostReservesPositiveFloor(t *testing.T) {
	s, _ := newA2ABudgetTestServer(t, "allow")
	id := &domain.IdentityContext{
		OrgID:              "org-a2a-floor",
		VirtualKeyID:       "vk-a2a-floor",
		KeyMaxBudgetMicros: 15_000,
	}
	unattested := func(context.Context, string) (int64, bool, error) { return 0, false, nil }

	handle, _, err := s.acquireQuotaUsingEstimator(context.Background(), id, "a2a/custom-agent", 10, 0, "req-a2a-1", unattested)
	if err != nil {
		t.Fatalf("expected conservative floor admission, got %v", err)
	}
	handle.Reconcile(10, 0, 10_000)

	_, _, err = s.acquireQuotaUsingEstimator(context.Background(), id, "a2a/custom-agent", 10, 0, "req-a2a-2", unattested)
	var gwErr *domain.GatewayError
	if !errors.As(err, &gwErr) || gwErr.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected exhausted budget after positive A2A floor charge, got %v", err)
	}
}

func TestA2AUnattestedZeroCostDeniedUnderStrictPolicy(t *testing.T) {
	s, _ := newA2ABudgetTestServer(t, "deny")
	id := &domain.IdentityContext{
		OrgID:              "org-a2a-deny",
		VirtualKeyID:       "vk-a2a-deny",
		KeyMaxBudgetMicros: 1_000_000,
	}
	unattested := func(context.Context, string) (int64, bool, error) { return 0, false, nil }
	if _, _, err := s.acquireQuotaUsingEstimator(context.Background(), id, "a2a/custom-agent", 10, 0, "req-a2a-deny", unattested); err == nil {
		t.Fatal("expected unattested zero-cost A2A admission to be rejected under deny policy")
	}
}

func TestA2AAttestedZeroCostStripsBudgets(t *testing.T) {
	s, _ := newA2ABudgetTestServer(t, "allow")
	id := &domain.IdentityContext{
		OrgID:              "org-a2a-attested",
		VirtualKeyID:       "vk-a2a-attested",
		KeyMaxBudgetMicros: 1,
		KeySpentMicros:     1,
	}
	attested := func(context.Context, string) (int64, bool, error) { return 0, true, nil }
	handle, _, err := s.acquireQuotaUsingEstimator(context.Background(), id, "a2a/zero-cost", 10, 0, "req-a2a-attested", attested)
	if err != nil {
		t.Fatalf("attested zero-cost admission should succeed: %v", err)
	}
	handle.Reconcile(10, 0, 0)
}
