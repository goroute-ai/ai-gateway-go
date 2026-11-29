package finops

import (
	"testing"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
)

func TestEstimateModerationCostUpperBound(t *testing.T) {
	freeMod := &domain.GlobalModel{
		ID:                      "openai/omni-moderation-latest",
		PricingStatus:           domain.PricingStatusVerified,
		PricingProvenanceSource: "openai-moderation-free-tier",
		InputCostMicrosPer1M:    0,
		OutputCostMicrosPer1M:   0,
	}
	if got, ok := EstimateModerationCostUpperBound(freeMod, 500); !ok || got != 0 {
		t.Fatalf("attested free moderation = (%d, %v), want (0, true)", got, ok)
	}

	unverified := &domain.GlobalModel{
		ID:                      "openai/omni-moderation-latest",
		PricingStatus:           domain.PricingStatusUnknown,
		PricingProvenanceSource: "openai-moderation-free-tier",
	}
	if _, ok := EstimateModerationCostUpperBound(unverified, 500); ok {
		t.Fatal("expected unverified moderation to fail closed")
	}

	paid := &domain.GlobalModel{
		ID:                      "custom/paid-mod",
		PricingStatus:           domain.PricingStatusCustom,
		PricingProvenanceSource: "custom-contract",
		InputCostMicrosPer1M:    200_000,
	}
	if got, ok := EstimateModerationCostUpperBound(paid, 1000); !ok || got != 200 {
		t.Fatalf("paid moderation = (%d, %v), want (200, true)", got, ok)
	}
}

func TestEstimateAudioSTTCostUpperBound(t *testing.T) {
	whisper := &domain.GlobalModel{
		ID:                          "openai/whisper-1",
		PricingStatus:               domain.PricingStatusVerified,
		PricingProvenanceSource:     "https://openai.com/api/pricing/",
		AudioSTTCostMicrosPerSecond: 100, // $0.006/min = 100 micros/sec
	}
	// 5,000 bytes at conservative 500 bytes/sec = 10 seconds => 1000 micros
	if got, ok := EstimateAudioSTTCostUpperBound(whisper, 5000); !ok || got != 1000 {
		t.Fatalf("STT 5000B estimate = (%d, %v), want (1000, true)", got, ok)
	}
	// Zero-byte upload still reserves minimum 1 second
	if got, ok := EstimateAudioSTTCostUpperBound(whisper, 0); !ok || got != 100 {
		t.Fatalf("STT 0B estimate = (%d, %v), want (100, true)", got, ok)
	}
	// Overflow rejected
	overflowModel := &domain.GlobalModel{
		PricingStatus:               domain.PricingStatusVerified,
		PricingProvenanceSource:     "overflow-test",
		AudioSTTCostMicrosPerSecond: maxInt64,
	}
	if _, ok := EstimateAudioSTTCostUpperBound(overflowModel, 5000); ok {
		t.Fatal("expected overflowing STT estimate to fail closed")
	}
	// Missing STT rate without provenance fails closed
	noRate := &domain.GlobalModel{
		PricingStatus: domain.PricingStatusVerified,
	}
	if _, ok := EstimateAudioSTTCostUpperBound(noRate, 5000); ok {
		t.Fatal("expected missing unattested STT rate to fail closed")
	}
}
