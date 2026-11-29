package catalog

import (
	"testing"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
)

func TestMergeForUpsert_PreservesAttestedPricingOpsAndContext(t *testing.T) {
	discoveredAt := time.Date(2026, 1, 10, 0, 0, 0, 0, time.UTC)
	prev := &domain.GlobalModel{
		ID:                      "ollama/qwen2.5:0.5b",
		Provider:                domain.ProviderOllama,
		ModelName:               "qwen2.5:0.5b",
		MaxInputTokens:          32768,
		MaxOutputTokens:         8192,
		SupportsStreaming:       true,
		SupportsTools:           true,
		InputCostMicrosPer1M:    0,
		OutputCostMicrosPer1M:   0,
		PricingVersion:          2,
		PricingStatus:           domain.PricingStatusVerified,
		PricingProvenanceSource: "self-hosted-ollama-default",
		PricingEffectiveDate:    "2026-11-25",
		LifecycleStatus:         domain.ModelStatusActive,
		SupportedOperations:     []domain.OperationType{domain.OperationChat, domain.OperationCompletion},
		Capabilities: domain.ModelCapabilities{
			Streaming:         domain.CapabilitySupported,
			Tools:             domain.CapabilitySupported,
			StructuredOutputs: domain.CapabilitySupported,
		},
		DiscoveredAt: discoveredAt,
	}

	next := &domain.GlobalModel{
		ID:                      "ollama/qwen2.5:0.5b",
		Provider:                domain.ProviderOllama,
		ModelName:               "qwen2.5:0.5b",
		MaxInputTokens:          128000,
		MaxOutputTokens:         16384,
		InputCostMicrosPer1M:    0,
		OutputCostMicrosPer1M:   0,
		PricingVersion:          1,
		PricingStatus:           domain.PricingStatusUnknown,
		PricingProvenanceSource: "discovery",
		LifecycleStatus:         domain.ModelStatusDiscovered,
		SupportedOperations:     []domain.OperationType{domain.OperationChat},
		Capabilities:            domain.ModelCapabilities{Streaming: domain.CapabilityUnknown},
	}

	merged, preserved := MergeForUpsert(prev, next)
	if !preserved {
		t.Fatal("expected preserved=true when merging unverified next over verified prev")
	}
	if merged.PricingStatus != domain.PricingStatusVerified {
		t.Fatalf("PricingStatus = %q, want verified", merged.PricingStatus)
	}
	if merged.PricingProvenanceSource != "self-hosted-ollama-default" {
		t.Fatalf("PricingProvenanceSource = %q, want self-hosted-ollama-default", merged.PricingProvenanceSource)
	}
	if merged.PricingVersion != 2 {
		t.Fatalf("PricingVersion = %d, want 2", merged.PricingVersion)
	}
	if merged.MaxInputTokens != 32768 || merged.MaxOutputTokens != 8192 {
		t.Fatalf("context limits = (%d, %d), want (32768, 8192)", merged.MaxInputTokens, merged.MaxOutputTokens)
	}
	if !merged.SupportsOperation(domain.OperationCompletion) || !merged.SupportsOperation(domain.OperationChat) {
		t.Fatalf("SupportedOperations = %v, want both chat and completion", merged.SupportedOperations)
	}
	if merged.Capabilities.StructuredOutputs != domain.CapabilitySupported {
		t.Fatalf("StructuredOutputs = %q, want supported", merged.Capabilities.StructuredOutputs)
	}
	if merged.LifecycleStatus != domain.ModelStatusActive {
		t.Fatalf("LifecycleStatus = %q, want active", merged.LifecycleStatus)
	}
	if !merged.DiscoveredAt.Equal(discoveredAt) {
		t.Fatalf("DiscoveredAt = %v, want %v", merged.DiscoveredAt, discoveredAt)
	}
}

func TestMergeForUpsert_AllowsAttestedUpgrade(t *testing.T) {
	prev := &domain.GlobalModel{
		ID:                   "openai/gpt-4o-mini",
		PricingStatus:        domain.PricingStatusUnknown,
		InputCostMicrosPer1M: 150000,
	}
	next := &domain.GlobalModel{
		ID:                      "openai/gpt-4o-mini",
		PricingStatus:           domain.PricingStatusVerified,
		PricingProvenanceSource: "https://openai.com/api/pricing/",
		InputCostMicrosPer1M:    150000,
		OutputCostMicrosPer1M:   600000,
	}
	merged, preserved := MergeForUpsert(prev, next)
	if preserved {
		t.Fatal("expected preserved=false when upgrading unknown -> verified")
	}
	if merged.PricingStatus != domain.PricingStatusVerified || merged.OutputCostMicrosPer1M != 600000 {
		t.Fatalf("unexpected merged model: %+v", merged)
	}
}
