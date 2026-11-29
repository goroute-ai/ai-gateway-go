package modelmgmt

import (
	"fmt"
	"strings"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	catalog "github.com/goroute-ai/ai-gateway-go/internal/modelcatalog"
)

// EnrichDiscoveredModel populates capability flags, context window sizes, and default micro-dollar pricing
// for discovered models. It consults the embedded model catalog first, then applies explicit family
// inference heuristics while keeping pricing status unverified (PricingStatusUnknown).
func EnrichDiscoveredModel(dm domain.DiscoveredModel, autoApprove bool) *domain.GlobalModel {
	now := time.Now().UTC()
	status := domain.ModelStatusDiscovered
	if autoApprove {
		status = domain.ModelStatusActive
	}

	if catModel, ok := catalog.LookupByProviderAndModel(dm.Provider, dm.ModelName); ok {
		catModel.ID = fmt.Sprintf("%s/%s", dm.Provider, dm.ModelName)
		catModel.Provider = dm.Provider
		catModel.ModelName = dm.ModelName
		if dm.DisplayName != "" {
			catModel.DisplayName = dm.DisplayName
		}
		catModel.LifecycleStatus = status
		catModel.DiscoveredAt = now
		catModel.UpdatedAt = now
		return catModel
	}

	gm := &domain.GlobalModel{
		ID:                fmt.Sprintf("%s/%s", dm.Provider, dm.ModelName),
		Provider:          dm.Provider,
		ModelName:         dm.ModelName,
		DisplayName:       dm.DisplayName,
		MaxInputTokens:    128000,
		MaxOutputTokens:   16384,
		SupportsStreaming: true,
		SupportsTools:     true,
		SupportsInference: true,
		// Discovery only confirms that a provider lists the model; it does not
		// establish legacy /completions support for that specific model.
		SupportedOperations: []domain.OperationType{domain.OperationChat},
		PricingStatus:       domain.PricingStatusUnknown,
		LifecycleStatus:     status,
		DiscoveredAt:        now,
		UpdatedAt:           now,
	}
	if gm.DisplayName == "" {
		gm.DisplayName = dm.ModelName
	}

	if inf := catalog.InferFamilyCapabilities(dm.ModelName); inf.Inferred {
		gm.MaxInputTokens = inf.MaxInputTokens
		gm.MaxOutputTokens = inf.MaxOutputTokens
		gm.Capabilities = inf.Capabilities
		gm.SupportsVision = inf.Capabilities.Vision == domain.CapabilitySupported
		gm.SupportsReasoning = inf.Capabilities.Reasoning == domain.CapabilitySupported
		gm.SupportsTools = inf.Capabilities.Tools == domain.CapabilitySupported
		gm.SupportsStreaming = inf.Capabilities.Streaming == domain.CapabilitySupported
	}

	lower := strings.ToLower(dm.ModelName)

	// Capability heuristics
	if strings.Contains(lower, "embed") || strings.Contains(lower, "minilm") || strings.Contains(lower, "bge-") || strings.Contains(lower, "mxbai") {
		gm.SupportsEmbeddings = true
		gm.SupportsStreaming = false
		gm.SupportsTools = false
		gm.SupportedOperations = []domain.OperationType{domain.OperationEmbedding}
		gm.MaxInputTokens = 8192
		gm.MaxOutputTokens = 1536
	}
	if strings.Contains(lower, "gpt-4") || strings.Contains(lower, "claude") || strings.Contains(lower, "gemini") {
		gm.SupportsVision = true
	}
	if strings.HasPrefix(lower, "o1") || strings.HasPrefix(lower, "o3") || strings.HasPrefix(lower, "o4") ||
		strings.Contains(lower, "sonnet-4") || strings.Contains(lower, "opus-4") ||
		strings.Contains(lower, "deepseek-r1") ||
		strings.Contains(lower, "gemini-2.5") || strings.Contains(lower, "gemini-3") {
		gm.SupportsReasoning = true
	}

	// Default pricing table (micro-USD per 1M tokens)
	switch dm.Provider {
	case domain.ProviderOpenAI:
		switch {
		case strings.Contains(lower, "mini"):
			gm.InputCostMicrosPer1M = 400000
			gm.OutputCostMicrosPer1M = 1600000
			gm.CachedInputCostMicrosPer1M = 100000
		case strings.HasPrefix(lower, "o3") || strings.HasPrefix(lower, "o1"):
			gm.InputCostMicrosPer1M = 1100000
			gm.OutputCostMicrosPer1M = 4400000
			gm.ReasoningCostMicrosPer1M = 4400000
		case strings.Contains(lower, "embed"):
			gm.InputCostMicrosPer1M = 20000
		default:
			gm.InputCostMicrosPer1M = 2000000
			gm.OutputCostMicrosPer1M = 8000000
			gm.CachedInputCostMicrosPer1M = 500000
		}
	case domain.ProviderAnthropic:
		if strings.Contains(lower, "haiku") {
			gm.InputCostMicrosPer1M = 800000
			gm.OutputCostMicrosPer1M = 4000000
		} else {
			gm.InputCostMicrosPer1M = 3000000
			gm.OutputCostMicrosPer1M = 15000000
			gm.CachedInputCostMicrosPer1M = 300000
		}
	case domain.ProviderGroq:
		gm.MaxInputTokens = 131072
		if strings.Contains(lower, "8b") || strings.Contains(lower, "instant") {
			gm.InputCostMicrosPer1M = 50000
			gm.OutputCostMicrosPer1M = 80000
		}
	case domain.ProviderOpenRouter:
		if strings.Contains(lower, ":free") {
			gm.InputCostMicrosPer1M = 0
			gm.OutputCostMicrosPer1M = 0
		}
	case domain.ProviderOllama:
		gm.InputCostMicrosPer1M = 0
		gm.OutputCostMicrosPer1M = 0
		gm.CachedInputCostMicrosPer1M = 0
		gm.PricingStatus = domain.PricingStatusVerified
		gm.PricingProvenanceSource = "self-hosted-ollama-default"
		if !gm.SupportsEmbeddings {
			gm.SupportedOperations = []domain.OperationType{domain.OperationChat, domain.OperationCompletion}
		}
	case domain.ProviderGemini:
		if !gm.SupportsEmbeddings {
			gm.MaxInputTokens = 1048576
			gm.MaxOutputTokens = 65536
		}
		switch {
		case strings.Contains(lower, "embed"):
			gm.InputCostMicrosPer1M = 150000
			gm.OutputCostMicrosPer1M = 0
		case strings.Contains(lower, "flash-lite"):
			gm.InputCostMicrosPer1M = 100000
			gm.OutputCostMicrosPer1M = 400000
			gm.CachedInputCostMicrosPer1M = 10000
			gm.ReasoningCostMicrosPer1M = 400000
		case strings.Contains(lower, "flash"):
			gm.InputCostMicrosPer1M = 300000
			gm.OutputCostMicrosPer1M = 2500000
			gm.CachedInputCostMicrosPer1M = 30000
			gm.ReasoningCostMicrosPer1M = 2500000
		default:
			gm.InputCostMicrosPer1M = 1250000
			gm.OutputCostMicrosPer1M = 10000000
			gm.CachedInputCostMicrosPer1M = 125000
			gm.ReasoningCostMicrosPer1M = 10000000
		}
	}

	return gm
}
