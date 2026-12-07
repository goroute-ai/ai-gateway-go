package catalog

import (
	"maps"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
)

func isAttestedStatus(status domain.PricingStatus) bool {
	return status == domain.PricingStatusVerified || status == domain.PricingStatusCustom
}

// MergeForUpsert reconciles an incoming catalog/discovery GlobalModel (next) against
// an existing persisted row (prev). Operator-attested pricing, capabilities, supported
// operations, and context limits in prev are preserved over unverified/heuristic values.
// The second return value reports whether attested pricing from prev was preserved.
func MergeForUpsert(prev, next *domain.GlobalModel) (*domain.GlobalModel, bool) {
	if next == nil {
		if prev == nil {
			return nil, false
		}
		return cloneGlobalModel(prev), false
	}
	merged := cloneGlobalModel(next)
	if prev == nil {
		return merged, false
	}

	prevStatus := domain.ResolvePricingStatus(prev)
	nextStatus := domain.ResolvePricingStatus(next)
	preservedVerified := false

	if isAttestedStatus(prevStatus) && !isAttestedStatus(nextStatus) {
		merged.InputCostMicrosPer1M = prev.InputCostMicrosPer1M
		merged.OutputCostMicrosPer1M = prev.OutputCostMicrosPer1M
		merged.CachedInputCostMicrosPer1M = prev.CachedInputCostMicrosPer1M
		merged.CacheWriteCostMicrosPer1M = prev.CacheWriteCostMicrosPer1M
		merged.ReasoningCostMicrosPer1M = prev.ReasoningCostMicrosPer1M
		merged.ImageCostMicrosBase = prev.ImageCostMicrosBase
		merged.ImageCostMicrosHD = prev.ImageCostMicrosHD
		merged.AudioSTTCostMicrosPerSecond = prev.AudioSTTCostMicrosPerSecond
		merged.AudioTTSCostMicrosPer1KChars = prev.AudioTTSCostMicrosPer1KChars
		if prev.ModalityPricingJSON != nil {
			merged.ModalityPricingJSON = make(map[string]any, len(prev.ModalityPricingJSON))
			maps.Copy(merged.ModalityPricingJSON, prev.ModalityPricingJSON)
		}
		if prev.PricingVersion > 0 {
			merged.PricingVersion = prev.PricingVersion
		}
		merged.PricingStatus = prevStatus
		merged.PricingProvenanceSource = prev.PricingProvenanceSource
		merged.PricingEffectiveDate = prev.PricingEffectiveDate
		preservedVerified = true
	}

	// Preserve the union of SupportedOperations so model discovery never drops
	// operations explicitly declared by the existing catalog record (such as legacy /completions).
	merged.SupportedOperations = unionOperations(prev.SupportedOperations, next.SupportedOperations)

	// Merge tri-state capabilities: keep prev's known value when next is unknown.
	merged.Capabilities = mergeCapabilities(prev.ResolveCapabilities(), next.ResolveCapabilities())
	merged.SupportsStreaming = merged.Capabilities.Streaming == domain.CapabilitySupported || (merged.Capabilities.Streaming == domain.CapabilityUnknown && prev.SupportsStreaming)
	merged.SupportsTools = merged.Capabilities.Tools == domain.CapabilitySupported || (merged.Capabilities.Tools == domain.CapabilityUnknown && prev.SupportsTools)
	merged.SupportsVision = merged.Capabilities.Vision == domain.CapabilitySupported || (merged.Capabilities.Vision == domain.CapabilityUnknown && prev.SupportsVision)
	merged.SupportsReasoning = merged.Capabilities.Reasoning == domain.CapabilitySupported || (merged.Capabilities.Reasoning == domain.CapabilityUnknown && prev.SupportsReasoning)
	merged.SupportsEmbeddings = merged.Capabilities.Embeddings == domain.CapabilitySupported || (merged.Capabilities.Embeddings == domain.CapabilityUnknown && prev.SupportsEmbeddings)

	// Preserve attested or narrower explicit context windows over generic discovery defaults.
	if prev.MaxInputTokens > 0 && (preservedVerified || merged.MaxInputTokens <= 0 || (merged.MaxInputTokens == 128000 && prev.MaxInputTokens != 128000)) {
		merged.MaxInputTokens = prev.MaxInputTokens
	}
	if prev.MaxOutputTokens > 0 && (preservedVerified || merged.MaxOutputTokens <= 0 || (merged.MaxOutputTokens == 16384 && prev.MaxOutputTokens != 16384)) {
		merged.MaxOutputTokens = prev.MaxOutputTokens
	}

	if prev.LifecycleStatus != "" {
		merged.LifecycleStatus = prev.LifecycleStatus
	}
	if !prev.DiscoveredAt.IsZero() {
		merged.DiscoveredAt = prev.DiscoveredAt
	}
	return merged, preservedVerified
}

func unionOperations(a, b []domain.OperationType) []domain.OperationType {
	if len(a) == 0 && len(b) == 0 {
		return nil
	}
	seen := make(map[domain.OperationType]struct{}, len(a)+len(b))
	out := make([]domain.OperationType, 0, len(a)+len(b))
	for _, list := range [][]domain.OperationType{a, b} {
		for _, op := range list {
			if op == "" {
				continue
			}
			if _, ok := seen[op]; ok {
				continue
			}
			seen[op] = struct{}{}
			out = append(out, op)
		}
	}
	return out
}

func mergeCapState(prev, next domain.CapabilityState) domain.CapabilityState {
	if next == "" || next == domain.CapabilityUnknown {
		if prev != "" {
			return prev
		}
		return domain.CapabilityUnknown
	}
	return next
}

func mergeCapabilities(prev, next domain.ModelCapabilities) domain.ModelCapabilities {
	return domain.ModelCapabilities{
		Tools:             mergeCapState(prev.Tools, next.Tools),
		Streaming:         mergeCapState(prev.Streaming, next.Streaming),
		Vision:            mergeCapState(prev.Vision, next.Vision),
		Reasoning:         mergeCapState(prev.Reasoning, next.Reasoning),
		StructuredOutputs: mergeCapState(prev.StructuredOutputs, next.StructuredOutputs),
		Embeddings:        mergeCapState(prev.Embeddings, next.Embeddings),
		Moderation:        mergeCapState(prev.Moderation, next.Moderation),
		ImageGen:          mergeCapState(prev.ImageGen, next.ImageGen),
		AudioSTT:          mergeCapState(prev.AudioSTT, next.AudioSTT),
		AudioTTS:          mergeCapState(prev.AudioTTS, next.AudioTTS),
		Batches:           mergeCapState(prev.Batches, next.Batches),
		Realtime:          mergeCapState(prev.Realtime, next.Realtime),
	}
}

func cloneGlobalModel(m *domain.GlobalModel) *domain.GlobalModel {
	if m == nil {
		return nil
	}
	cp := *m
	if m.SupportedOperations != nil {
		cp.SupportedOperations = append([]domain.OperationType(nil), m.SupportedOperations...)
	}
	if m.ModalityPricingJSON != nil {
		cp.ModalityPricingJSON = make(map[string]any, len(m.ModalityPricingJSON))
		maps.Copy(cp.ModalityPricingJSON, m.ModalityPricingJSON)
	}
	if m.DeprecationDate != nil {
		dt := *m.DeprecationDate
		cp.DeprecationDate = &dt
	}
	return &cp
}
