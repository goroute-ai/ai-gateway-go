package guardrails

import (
	"fmt"
	"slices"
	"strings"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
)

const (
	maxBlockedKeywords          = 64
	maxBlockedKeywordLength     = 256
	maxBlockedKeywordTotalBytes = 8192
)

// ValidateBlockedKeywords enforces bounded, unambiguous blocked keyword policy
// entries so a tenant cannot force unbounded per-chunk scans or stream buffers.
func ValidateBlockedKeywords(keywords []string) error {
	if len(keywords) > maxBlockedKeywords {
		return fmt.Errorf("blocked_keywords exceeds maximum count of %d keywords", maxBlockedKeywords)
	}
	total := 0
	for i, raw := range keywords {
		if len(raw) > maxBlockedKeywordLength {
			return fmt.Errorf("blocked_keywords[%d] exceeds maximum length of %d bytes", i, maxBlockedKeywordLength)
		}
		keyword := strings.TrimSpace(raw)
		if keyword == "" {
			return fmt.Errorf("blocked_keywords[%d] must not be empty or whitespace-only", i)
		}
		for j := 0; j < len(keyword); j++ {
			if keyword[j] < 0x20 || keyword[j] == 0x7f {
				return fmt.Errorf("blocked_keywords[%d] contains an ASCII control character", i)
			}
		}
		total += len(keyword)
	}
	if total > maxBlockedKeywordTotalBytes {
		return fmt.Errorf("blocked_keywords cumulative size exceeds maximum of %d bytes", maxBlockedKeywordTotalBytes)
	}
	return nil
}

// ValidatePolicy validates every bounded field of a guardrail policy.
func ValidatePolicy(pol *domain.GuardrailPolicy) error {
	if pol == nil {
		return nil
	}
	if err := ValidateBlockedKeywords(pol.BlockedKeywords); err != nil {
		return err
	}
	return ValidateBlockedPatterns(pol.BlockedPatterns)
}

// normalizeGuardrailPolicy returns a copy whose blocked keywords are lowercased,
// trimmed, deduplicated, and bounded. Legacy persisted policies that exceed the
// admin limits continue to load with only the safe subset applied.
func normalizeGuardrailPolicy(pol *domain.GuardrailPolicy) *domain.GuardrailPolicy {
	if pol == nil {
		return nil
	}
	normalized := normalizeBlockedKeywords(pol.BlockedKeywords)
	if slices.Equal(pol.BlockedKeywords, normalized) {
		return pol
	}
	cp := *pol
	cp.BlockedKeywords = normalized
	return &cp
}

func normalizeBlockedKeywords(keywords []string) []string {
	if len(keywords) == 0 {
		return nil
	}
	out := make([]string, 0, min(len(keywords), maxBlockedKeywords))
	seen := make(map[string]struct{}, min(len(keywords), maxBlockedKeywords))
	totalBytes := 0
	for _, raw := range keywords {
		if len(out) >= maxBlockedKeywords || totalBytes >= maxBlockedKeywordTotalBytes {
			break
		}
		keyword := strings.ToLower(strings.TrimSpace(raw))
		if keyword == "" {
			continue
		}
		if len(keyword) > maxBlockedKeywordLength {
			continue
		}
		if totalBytes+len(keyword) > maxBlockedKeywordTotalBytes {
			break
		}
		if _, exists := seen[keyword]; exists {
			continue
		}
		seen[keyword] = struct{}{}
		out = append(out, keyword)
		totalBytes += len(keyword)
	}
	return out
}
