package finops

import (
	"fmt"
	"strings"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
)

const maxInt64 = int64(^uint64(0) >> 1)

func addProductSaturated(sum, amount, rate int64) (int64, bool) {
	if amount <= 0 || rate <= 0 {
		return sum, false
	}
	if amount > (maxInt64-sum)/rate {
		return maxInt64, true
	}
	return sum + amount*rate, false
}

func ceilDivPositive(numerator, denominator int64) int64 {
	if numerator <= 0 || denominator <= 0 {
		return 0
	}
	q := numerator / denominator
	if numerator%denominator != 0 {
		q++
	}
	return q
}

// IsAttestedZeroCost reports whether every priced dimension on gm is exactly zero
// and pricing is verified or custom with a non-empty provenance source. Only
// attested all-zero-rate models may be admitted budget-neutrally.
func IsAttestedZeroCost(gm *domain.GlobalModel) bool {
	if gm == nil {
		return false
	}
	status := domain.ResolvePricingStatus(gm)
	if status != domain.PricingStatusVerified && status != domain.PricingStatusCustom {
		return false
	}
	if strings.TrimSpace(gm.PricingProvenanceSource) == "" {
		return false
	}
	if gm.InputCostMicrosPer1M != 0 ||
		gm.OutputCostMicrosPer1M != 0 ||
		gm.CachedInputCostMicrosPer1M != 0 ||
		gm.CacheWriteCostMicrosPer1M != 0 ||
		gm.ReasoningCostMicrosPer1M != 0 ||
		gm.ImageCostMicrosBase != 0 ||
		gm.ImageCostMicrosHD != 0 ||
		gm.AudioSTTCostMicrosPerSecond != 0 ||
		gm.AudioTTSCostMicrosPer1KChars != 0 {
		return false
	}
	for _, v := range gm.ModalityPricingJSON {
		if !isZeroModalityPricingValue(v) {
			return false
		}
	}
	return true
}

func isZeroModalityPricingValue(v any) bool {
	switch x := v.(type) {
	case nil:
		return true
	case int:
		return x == 0
	case int64:
		return x == 0
	case float64:
		return x == 0
	case map[string]any:
		for _, inner := range x {
			if !isZeroModalityPricingValue(inner) {
				return false
			}
		}
		return true
	default:
		return false
	}
}

// EstimateTokenCostUpperBound prices a token request using the higher input,
// cached-input, output, and reasoning rates. It returns false when pricing is
// unverified, negative, overflows int64, or has an unattested zero rate for a
// requested token dimension. Verified or custom zero-cost models (such as
// self-hosted Ollama or free-tier endpoints) return (0, true) when attested
// with a non-empty pricing provenance source.
func EstimateTokenCostUpperBound(gm *domain.GlobalModel, inputTokens, outputTokens int) (int64, bool) {
	status := domain.ResolvePricingStatus(gm)
	if gm == nil || status == domain.PricingStatusUnknown || status == domain.PricingStatusUnrecorded {
		return 0, false
	}
	if inputTokens < 0 || outputTokens < 0 {
		return 0, false
	}
	if gm.InputCostMicrosPer1M < 0 || gm.CachedInputCostMicrosPer1M < 0 || gm.CacheWriteCostMicrosPer1M < 0 ||
		gm.OutputCostMicrosPer1M < 0 || gm.ReasoningCostMicrosPer1M < 0 {
		return 0, false
	}
	inputRate := gm.InputCostMicrosPer1M
	if gm.CachedInputCostMicrosPer1M > inputRate {
		inputRate = gm.CachedInputCostMicrosPer1M
	}
	if gm.CacheWriteCostMicrosPer1M > inputRate {
		inputRate = gm.CacheWriteCostMicrosPer1M
	}
	outputRate := gm.OutputCostMicrosPer1M
	if gm.ReasoningCostMicrosPer1M > outputRate {
		outputRate = gm.ReasoningCostMicrosPer1M
	}
	zeroAttested := strings.TrimSpace(gm.PricingProvenanceSource) != ""
	if (inputTokens > 0 && inputRate == 0 || outputTokens > 0 && outputRate == 0) && !zeroAttested {
		return 0, false
	}
	// Bound overflow before multiplying; guard denominators against zero rates.
	var inputNumerator int64
	if inputTokens > 0 && inputRate > 0 {
		if int64(inputTokens) > (maxInt64-999_999)/inputRate {
			return 0, false
		}
		inputNumerator = int64(inputTokens) * inputRate
	}
	var outputNumerator int64
	if outputTokens > 0 && outputRate > 0 {
		if int64(outputTokens) > (maxInt64-inputNumerator-999_999)/outputRate {
			return 0, false
		}
		outputNumerator = int64(outputTokens) * outputRate
	}
	numerator := inputNumerator + outputNumerator
	if numerator == 0 {
		return 0, true
	}
	return minInt64((numerator+999_999)/1_000_000, domain.MaxSafeMicroDollars), true
}

// CalculateCostMicros computes the exact financial cost in micro-dollars ($1.00 = 1,000,000 micro-dollars)
// using 64-bit integer arithmetic to avoid floating-point rounding drift.
func CalculateCostMicros(gm *domain.GlobalModel, usage domain.TokenUsage) int64 {
	if gm == nil {
		return 0
	}
	usage, _ = domain.SanitizeTokenUsage(&usage)

	promptTokens := int64(usage.PromptTokens)
	if promptTokens < 0 {
		promptTokens = 0
	}
	cachedPromptTokens := int64(usage.CachedPromptTokens)
	if cachedPromptTokens < 0 {
		cachedPromptTokens = 0
	}
	if cachedPromptTokens > promptTokens {
		cachedPromptTokens = promptTokens
	}
	nonCachedPrompt := promptTokens - cachedPromptTokens
	completionTokens := int64(usage.CompletionTokens)
	if completionTokens < 0 {
		completionTokens = 0
	}
	reasoningTokens := int64(usage.ReasoningTokens)
	if reasoningTokens < 0 {
		reasoningTokens = 0
	}
	if reasoningTokens > completionTokens {
		reasoningTokens = completionTokens
	}
	regularCompletion := completionTokens - reasoningTokens

	reasoningRate := gm.ReasoningCostMicrosPer1M
	if reasoningRate == 0 {
		reasoningRate = gm.OutputCostMicrosPer1M
	}

	cacheWriteRate := gm.CacheWriteCostMicrosPer1M
	if cacheWriteRate == 0 {
		cacheWriteRate = gm.InputCostMicrosPer1M
	}

	// Numerator is in (tokens * micro-dollars per 1M tokens) = pico-dollars (1e-12 USD)
	numerator := int64(0)
	overflow := false
	for _, charge := range [][2]int64{
		{nonCachedPrompt, gm.InputCostMicrosPer1M},
		{cachedPromptTokens, gm.CachedInputCostMicrosPer1M},
		{maxInt64SafeUsage(usage.CacheCreationTokens), cacheWriteRate},
		{regularCompletion, gm.OutputCostMicrosPer1M},
		{reasoningTokens, reasoningRate},
	} {
		var itemOverflow bool
		numerator, itemOverflow = addProductSaturated(numerator, charge[0], charge[1])
		overflow = overflow || itemOverflow
	}
	if overflow {
		return domain.MaxSafeMicroDollars
	}
	if numerator <= 0 {
		return 0
	}

	// Ceiling division by 1,000,000 so non-zero token usage on paid models never rounds down to 0 micro-dollars
	return minInt64(ceilDivPositive(numerator, 1_000_000), domain.MaxSafeMicroDollars)
}

func minInt64(a, b int64) int64 {
	if a < b {
		return a
	}
	return b
}

func maxInt64SafeUsage(value int) int64 {
	if value <= 0 {
		return 0
	}
	return int64(value)
}

// CalculateImageCostMicros calculates image cost strictly according to model, resolution, and quality.
func CalculateImageCostMicros(gm *domain.GlobalModel, quality string, size string, count int) int64 {
	if gm == nil || count <= 0 {
		return 0
	}
	unitCost := imageCostPerUnit(gm, quality, size)
	if unitCost <= 0 {
		return 0
	}
	if int64(count) > int64(^uint64(0)>>1)/unitCost {
		return domain.MaxSafeMicroDollars
	}
	return minInt64(unitCost*int64(count), domain.MaxSafeMicroDollars)
}

func imageCostPerUnit(gm *domain.GlobalModel, quality, size string) int64 {
	if gm == nil {
		return 0
	}
	quality = strings.ToLower(strings.TrimSpace(quality))
	if quality == "" {
		quality = "standard"
	}
	// Check if detailed modality pricing JSON has an exact model/quality/size rate
	if len(gm.ModalityPricingJSON) > 0 {
		key := fmt.Sprintf("%s_%s", quality, strings.ToLower(strings.TrimSpace(size)))
		if v, ok := gm.ModalityPricingJSON[key]; ok {
			switch val := v.(type) {
			case float64:
				if val > 0 && val < float64(int64(^uint64(0)>>1)) { // nosemgrep: goroute-finops-float64 -- overflow guard converting JSON float64 number to int64
					return int64(val)
				}
			case int64:
				if val > 0 {
					return val
				}
			}
		}
		for key := range gm.ModalityPricingJSON {
			if strings.HasPrefix(key, "standard_") || strings.HasPrefix(key, "high_") || strings.HasPrefix(key, "medium_") || strings.HasPrefix(key, "low_") || strings.HasPrefix(key, "hd_") || strings.HasPrefix(key, "xhigh_") || strings.HasPrefix(key, "max_") {
				// Variant pricing is known, but there is no exact quote for this
				// requested quality/size. Do not reuse a different variant's rate.
				return 0
			}
		}
	}

	base := gm.ImageCostMicrosBase
	if strings.EqualFold(quality, "hd") && gm.ImageCostMicrosHD > 0 {
		base = gm.ImageCostMicrosHD
	}
	return base
}

// CalculateAudioSTTCostMicros calculates STT cost based on duration in integer milliseconds.
func CalculateAudioSTTCostMicros(gm *domain.GlobalModel, durationMs int64) int64 {
	if gm == nil || durationMs <= 0 {
		return 0
	}
	ratePerSec := gm.AudioSTTCostMicrosPerSecond
	if ratePerSec <= 0 {
		return 0
	}
	// Integer ceiling division: (durationMs * ratePerSec + 999) / 1000
	if durationMs > (maxInt64-999)/ratePerSec {
		return domain.MaxSafeMicroDollars
	}
	return minInt64(ceilDivPositive(durationMs*ratePerSec, 1000), domain.MaxSafeMicroDollars)
}

// CalculateAudioTTSCostMicros calculates TTS cost based on character count.
func CalculateAudioTTSCostMicros(gm *domain.GlobalModel, charCount int) int64 {
	if gm == nil || charCount <= 0 {
		return 0
	}
	ratePer1K := gm.AudioTTSCostMicrosPer1KChars
	if ratePer1K <= 0 {
		return 0
	}
	// Integer ceiling division by 1,000: (chars * ratePer1K + 999) / 1000
	amount := int64(charCount)
	if amount > (maxInt64-999)/ratePer1K {
		return domain.MaxSafeMicroDollars
	}
	return minInt64(ceilDivPositive(amount*ratePer1K, 1000), domain.MaxSafeMicroDollars)
}

// EstimateImageCostUpperBound computes a deterministic pre-dispatch budget bound for image generation.
// Returns false when pricing is unverified or no positive image rate applies.
func EstimateImageCostUpperBound(gm *domain.GlobalModel, quality, size string, count int) (int64, bool) {
	status := domain.ResolvePricingStatus(gm)
	if gm == nil || status == domain.PricingStatusUnknown || status == domain.PricingStatusUnrecorded {
		return 0, false
	}
	if count <= 0 {
		return 0, false
	}
	unitCost := imageCostPerUnit(gm, quality, size)
	if unitCost <= 0 || int64(count) > int64(^uint64(0)>>1)/unitCost {
		return 0, false
	}
	return unitCost * int64(count), true
}

// EstimateAudioTTSCostUpperBound computes a deterministic pre-dispatch budget bound for TTS requests.
// Returns false when pricing is unverified or the TTS rate is non-positive.
func EstimateAudioTTSCostUpperBound(gm *domain.GlobalModel, charCount int) (int64, bool) {
	status := domain.ResolvePricingStatus(gm)
	if gm == nil || status == domain.PricingStatusUnknown || status == domain.PricingStatusUnrecorded {
		return 0, false
	}
	if charCount <= 0 || gm.AudioTTSCostMicrosPer1KChars <= 0 {
		return 0, false
	}
	return CalculateAudioTTSCostMicros(gm, charCount), true
}
