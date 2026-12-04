package router

import (
	"testing"
	"time"
)

func TestPrioritySettlementUsesAdmissionBucket(t *testing.T) {
	limiter := NewDynamicPriorityLimiter(nil, nil, DynamicPriorityConfig{Enabled: true})
	now := time.Now().Truncate(time.Minute)
	limiter.nowFn = func() time.Time { return now }
	req := PriorityCapacityRequest{
		OrgID: "test-org", Model: "test-model", CallerID: "test-caller",
		BaseTPM: 100, CapTPM: 300, EstimatedTokens: 30,
	}
	allowance, err := limiter.Admit(t.Context(), req)
	if err != nil || allowance.settleTokens == nil {
		t.Fatalf("priority admission = %+v, %v", allowance, err)
	}
	oldKey := PriorityCallerRPMKey(req.OrgID, req.Model, req.CallerID, limiter.windowBucket(now))
	now = now.Add(time.Minute)
	allowance.settleTokens(10)
	allowance.settleTokens(0)
	if got := limiter.localPriorityUsage[oldKey].tpm; got != 10 {
		t.Fatalf("settled TPM in admission bucket = %d, want 10", got)
	}
	newKey := PriorityCallerRPMKey(req.OrgID, req.Model, req.CallerID, limiter.windowBucket(now))
	if _, ok := limiter.localPriorityUsage[newKey]; ok {
		t.Fatal("settlement created a counter in the current bucket")
	}
}
