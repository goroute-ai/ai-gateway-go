package guardrails

import (
	"strings"
	"testing"
)

func TestNormalizeBlockedKeywordsBoundsLegacyPolicies(t *testing.T) {
	keywords := make([]string, 100)
	for i := range keywords {
		keywords[i] = strings.Repeat("k", i%8+1)
	}
	if got := len(normalizeBlockedKeywords(keywords)); got > maxBlockedKeywords {
		t.Fatalf("legacy keyword policy normalized to %d keywords, want <= %d", got, maxBlockedKeywords)
	}

	oversized := strings.Repeat("x", maxBlockedKeywordLength+1)
	normalized := normalizeBlockedKeywords([]string{"safe", oversized})
	if len(normalized) != 1 || normalized[0] != "safe" {
		t.Fatalf("oversized legacy keyword was not dropped: %#v", normalized)
	}

	total := make([]string, 0, maxBlockedKeywords)
	for i := 0; i < maxBlockedKeywords; i++ {
		total = append(total, strings.Repeat("y", maxBlockedKeywordLength))
	}
	normalized = normalizeBlockedKeywords(total)
	var bytes int
	for _, keyword := range normalized {
		bytes += len(keyword)
	}
	if bytes > maxBlockedKeywordTotalBytes {
		t.Fatalf("legacy keyword policy normalized to %d bytes, want <= %d", bytes, maxBlockedKeywordTotalBytes)
	}
}
