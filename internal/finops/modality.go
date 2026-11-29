package finops

import (
	"strings"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
)

// conservativeAudioBytesPerSecond assumes a >= 4 kbps floor (~500 bytes/sec)
// so pre-dispatch STT duration upper bounds never under-estimate compressed speech.
const conservativeAudioBytesPerSecond int64 = 500

// EstimateModerationCostUpperBound computes a conservative pre-dispatch upper-bound
// cost in micro-dollars for /v1/moderations requests. Verified or custom zero-cost
// moderation models (such as OpenAI's free moderation tier) return (0, true) when
// attested with a non-empty pricing provenance source.
func EstimateModerationCostUpperBound(gm *domain.GlobalModel, inputTokens int) (int64, bool) {
	if inputTokens < 0 {
		return 0, false
	}
	return EstimateTokenCostUpperBound(gm, inputTokens, 0)
}

// EstimateAudioSTTCostUpperBound computes a conservative pre-dispatch upper-bound
// cost in micro-dollars for /v1/audio/transcriptions and /v1/audio/translations
// based on uploaded file size in bytes (assuming >= 4 kbps, i.e., 500 bytes/sec).
func EstimateAudioSTTCostUpperBound(gm *domain.GlobalModel, sizeBytes int64) (int64, bool) {
	status := domain.ResolvePricingStatus(gm)
	if gm == nil || status == domain.PricingStatusUnknown || status == domain.PricingStatusUnrecorded {
		return 0, false
	}
	if sizeBytes < 0 || gm.AudioSTTCostMicrosPerSecond < 0 {
		return 0, false
	}
	ratePerSec := gm.AudioSTTCostMicrosPerSecond
	zeroAttested := strings.TrimSpace(gm.PricingProvenanceSource) != ""
	if ratePerSec == 0 {
		if zeroAttested {
			return 0, true
		}
		return 0, false
	}
	estSeconds := int64(1)
	if sizeBytes > 0 {
		estSeconds = max(ceilDivPositive(sizeBytes, conservativeAudioBytesPerSecond), 1)
	}
	if estSeconds > maxInt64/ratePerSec {
		return 0, false
	}
	return estSeconds * ratePerSec, true
}
