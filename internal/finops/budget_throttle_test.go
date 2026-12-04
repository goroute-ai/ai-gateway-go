package finops_test

import (
	"testing"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/finops"
)

func TestApplyBudgetThrottlePreservesBudgetOnlyScopes(t *testing.T) {
	id := &domain.IdentityContext{
		KeyMaxBudgetMicros:          1_000,
		KeySpentMicros:              1_000,
		KeyThrottleOnBudgetExceeded: true,
		KeyRPMLimit:                 0,
		KeyTPMLimit:                 0,
		OrgMaxBudgetMicros:          5_000,
		OrgSpentMicros:              5_000,
		OrgThrottleOnBudgetExceeded: true,
		OrgRPMLimit:                 100,
		OrgTPMLimit:                 1000,
	}

	eff, applied := finops.ApplyBudgetThrottle(id, 0.10)
	if !applied {
		t.Fatal("expected org scope with positive RPM/TPM to be throttled")
	}
	if eff.KeyMaxBudgetMicros != 1_000 {
		t.Fatalf("budget-only key scope lost its ceiling: %d", eff.KeyMaxBudgetMicros)
	}
	if eff.OrgMaxBudgetMicros != 0 {
		t.Fatalf("throttled org scope should clear its monetary ceiling, got %d", eff.OrgMaxBudgetMicros)
	}
	if eff.OrgRPMLimit != 10 || eff.OrgTPMLimit != 100 {
		t.Fatalf("unexpected org throttled limits: rpm=%d tpm=%d", eff.OrgRPMLimit, eff.OrgTPMLimit)
	}
}

func TestApplyBudgetThrottleNoPositiveRateLimitsKeepsDenied(t *testing.T) {
	id := &domain.IdentityContext{
		TeamMaxBudgetMicros:          2_000,
		TeamSpentMicros:              2_000,
		TeamThrottleOnBudgetExceeded: true,
	}

	eff, applied := finops.ApplyBudgetThrottle(id, 0.10)
	if applied {
		t.Fatal("budget-only scope without positive RPM/TPM must not report throttle applied")
	}
	if eff != id {
		t.Fatal("expected unchanged identity context for budget-only scope")
	}
	if eff.TeamMaxBudgetMicros != 2_000 {
		t.Fatalf("budget ceiling must be preserved, got %d", eff.TeamMaxBudgetMicros)
	}
}
