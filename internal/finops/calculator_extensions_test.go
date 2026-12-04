package finops

import (
	"testing"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
)

func TestCalculateCostMicros_CacheCreationTokens(t *testing.T) {
	gm := &domain.GlobalModel{
		InputCostMicrosPer1M:       3_000_000, // $3.00 / 1M
		CachedInputCostMicrosPer1M: 300_000,   // $0.30 / 1M
		CacheWriteCostMicrosPer1M:  3_750_000, // $3.75 / 1M
		OutputCostMicrosPer1M:      15_000_000,
	}
	usage := domain.TokenUsage{
		PromptTokens:        1000, // 800 non-cached + 200 cached read
		CachedPromptTokens:  200,
		CacheCreationTokens: 400,
		CompletionTokens:    100,
	}
	// Expected pico-dollars:
	// 800 * 3_000_000 = 2_400_000_000
	// 200 * 300_000   =    60_000_000
	// 400 * 3_750_000 = 1_500_000_000
	// 100 * 15_000_000 = 1_500_000_000
	// Total = 5_460_000_000 -> 5460 micro-dollars
	got := CalculateCostMicros(gm, usage)
	if got != 5460 {
		t.Fatalf("CalculateCostMicros = %d, want 5460", got)
	}
}

func TestModalityBudgetUpperBounds_FailClosedOnUnknown(t *testing.T) {
	unverified := &domain.GlobalModel{
		PricingStatus:                domain.PricingStatusUnknown,
		ImageCostMicrosBase:          40000,
		AudioTTSCostMicrosPer1KChars: 15000,
	}
	if _, ok := EstimateImageCostUpperBound(unverified, "standard", "1024x1024", 1); ok {
		t.Errorf("expected EstimateImageCostUpperBound to fail closed on PricingStatusUnknown")
	}
	if _, ok := EstimateAudioTTSCostUpperBound(unverified, 500); ok {
		t.Errorf("expected EstimateAudioTTSCostUpperBound to fail closed on PricingStatusUnknown")
	}

	verified := &domain.GlobalModel{
		PricingStatus:                domain.PricingStatusVerified,
		ImageCostMicrosBase:          40000,
		ImageCostMicrosHD:            80000,
		AudioTTSCostMicrosPer1KChars: 15000,
	}
	if cost, ok := EstimateImageCostUpperBound(verified, "hd", "1024x1024", 2); !ok || cost != 160000 {
		t.Errorf("EstimateImageCostUpperBound = (%d, %v), want (160000, true)", cost, ok)
	}
	if cost, ok := EstimateAudioTTSCostUpperBound(verified, 1000); !ok || cost != 15000 {
		t.Errorf("EstimateAudioTTSCostUpperBound = (%d, %v), want (15000, true)", cost, ok)
	}
}

func TestImageBudgetUpperBoundRejectsOverflow(t *testing.T) {
	gm := &domain.GlobalModel{
		PricingStatus:       domain.PricingStatusVerified,
		ImageCostMicrosBase: int64(^uint64(0) >> 1),
	}
	if _, ok := EstimateImageCostUpperBound(gm, "standard", "1024x1024", 2); ok {
		t.Fatal("expected image budget estimator to reject an overflowing amount")
	}
	if got := CalculateImageCostMicros(gm, "standard", "1024x1024", 2); got != domain.MaxSafeMicroDollars {
		t.Fatalf("overflowed image cost = %d, want saturated MaxSafeMicroDollars", got)
	}
}

func TestImageBudgetUpperBoundRequiresExactVariantWhenVariantsExist(t *testing.T) {
	gm := &domain.GlobalModel{
		PricingStatus: domain.PricingStatusVerified,
		ModalityPricingJSON: map[string]any{
			"standard_1024x1024": int64(9000),
			"high_1024x1024":     int64(45000),
		},
		ImageCostMicrosBase: 9000,
	}
	if cost, ok := EstimateImageCostUpperBound(gm, "", "1024x1024", 1); !ok || cost != 9000 {
		t.Fatalf("default quality estimate = (%d, %v), want (9000, true)", cost, ok)
	}
	if _, ok := EstimateImageCostUpperBound(gm, "high", "1024x1536", 1); ok {
		t.Fatal("expected estimator to reject a size without an exact variant price")
	}
}

func TestSettlementCalculatorsSaturateOnOverflow(t *testing.T) {
	gm := &domain.GlobalModel{
		InputCostMicrosPer1M:         maxInt64,
		OutputCostMicrosPer1M:        maxInt64,
		AudioSTTCostMicrosPerSecond:  maxInt64,
		AudioTTSCostMicrosPer1KChars: maxInt64,
	}
	if got := CalculateCostMicros(gm, domain.TokenUsage{PromptTokens: 2}); got != domain.MaxSafeMicroDollars {
		t.Fatalf("token cost = %d, want saturated MaxSafeMicroDollars", got)
	}
	if got := CalculateAudioSTTCostMicros(gm, maxInt64); got != domain.MaxSafeMicroDollars {
		t.Fatalf("STT cost = %d, want saturated MaxSafeMicroDollars", got)
	}
	if got := CalculateAudioTTSCostMicros(gm, int(^uint(0)>>1)); got != domain.MaxSafeMicroDollars {
		t.Fatalf("TTS cost = %d, want saturated MaxSafeMicroDollars", got)
	}
}

func TestEstimateTokenCostUpperBound_AttestedZeroRatesAndSafety(t *testing.T) {
	tests := []struct {
		name      string
		gm        *domain.GlobalModel
		inTok     int
		outTok    int
		wantCost  int64
		wantValid bool
	}{
		{
			name: "verified_attested_zero_ollama_chat",
			gm: &domain.GlobalModel{
				PricingStatus:           domain.PricingStatusVerified,
				PricingProvenanceSource: "self-hosted-ollama-default",
				InputCostMicrosPer1M:    0,
				OutputCostMicrosPer1M:   0,
			},
			inTok: 120, outTok: 256,
			wantCost: 0, wantValid: true,
		},
		{
			name: "custom_attested_zero_embedding",
			gm: &domain.GlobalModel{
				PricingStatus:           domain.PricingStatusCustom,
				PricingProvenanceSource: "internal-free-tier",
				InputCostMicrosPer1M:    0,
				OutputCostMicrosPer1M:   0,
			},
			inTok: 500, outTok: 0,
			wantCost: 0, wantValid: true,
		},
		{
			name: "verified_zero_without_provenance_fails_closed",
			gm: &domain.GlobalModel{
				PricingStatus:        domain.PricingStatusVerified,
				InputCostMicrosPer1M: 0,
			},
			inTok: 100, outTok: 50,
			wantCost: 0, wantValid: false,
		},
		{
			name: "unknown_with_provenance_still_fails_closed",
			gm: &domain.GlobalModel{
				PricingStatus:           domain.PricingStatusUnknown,
				PricingProvenanceSource: "self-hosted-ollama-default",
				InputCostMicrosPer1M:    0,
				OutputCostMicrosPer1M:   0,
			},
			inTok: 100, outTok: 50,
			wantCost: 0, wantValid: false,
		},
		{
			name: "negative_rate_rejected",
			gm: &domain.GlobalModel{
				PricingStatus:           domain.PricingStatusVerified,
				PricingProvenanceSource: "bad-data",
				InputCostMicrosPer1M:    -1,
				OutputCostMicrosPer1M:   100,
			},
			inTok: 10, outTok: 10,
			wantCost: 0, wantValid: false,
		},
		{
			name: "overflow_rejected",
			gm: &domain.GlobalModel{
				PricingStatus:           domain.PricingStatusVerified,
				PricingProvenanceSource: "paid",
				InputCostMicrosPer1M:    maxInt64,
				OutputCostMicrosPer1M:   100,
			},
			inTok: 2, outTok: 1,
			wantCost: 0, wantValid: false,
		},
		{
			name: "attested_mixed_zero_input_paid_output_no_div_zero",
			gm: &domain.GlobalModel{
				PricingStatus:           domain.PricingStatusVerified,
				PricingProvenanceSource: "promo-input-free",
				InputCostMicrosPer1M:    0,
				OutputCostMicrosPer1M:   1_000_000,
			},
			inTok: 1000, outTok: 10,
			wantCost: 10, wantValid: true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := EstimateTokenCostUpperBound(tc.gm, tc.inTok, tc.outTok)
			if ok != tc.wantValid || got != tc.wantCost {
				t.Fatalf("EstimateTokenCostUpperBound = (%d, %v), want (%d, %v)", got, ok, tc.wantCost, tc.wantValid)
			}
		})
	}
}
