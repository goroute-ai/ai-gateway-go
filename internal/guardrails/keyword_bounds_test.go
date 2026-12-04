package guardrails

import (
	"strings"
	"testing"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
)

func TestValidateBlockedKeywordsEnforcesBounds(t *testing.T) {
	tooMany := make([]string, maxBlockedKeywords+1)
	for i := range tooMany {
		tooMany[i] = "keyword-" + strings.Repeat("a", i%8)
	}
	tooLarge := make([]string, 33)
	for i := range tooLarge {
		tooLarge[i] = strings.Repeat(string(rune('a'+i%26)), 256)
	}

	tests := []struct {
		name     string
		keywords []string
		want     string
	}{
		{name: "too many", keywords: tooMany, want: "maximum count"},
		{name: "too long", keywords: []string{strings.Repeat("a", maxBlockedKeywordLength+1)}, want: "maximum length"},
		{name: "cumulative too large", keywords: tooLarge, want: "cumulative size"},
		{name: "empty", keywords: []string{"ok", "   "}, want: "empty or whitespace-only"},
		{name: "control character", keywords: []string{"bad\x00term"}, want: "control character"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateBlockedKeywords(tc.keywords)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("ValidateBlockedKeywords() = %v, want error containing %q", err, tc.want)
			}
		})
	}
}

func TestValidateBlockedKeywordsAcceptsBoundary(t *testing.T) {
	perKeyword := maxBlockedKeywordTotalBytes / maxBlockedKeywords
	keywords := make([]string, maxBlockedKeywords)
	for i := range keywords {
		keywords[i] = strings.Repeat(string(rune('a'+i%26)), perKeyword)
	}
	if len(keywords)*perKeyword != maxBlockedKeywordTotalBytes {
		t.Fatalf("test fixture uses %d total bytes, want %d", len(keywords)*perKeyword, maxBlockedKeywordTotalBytes)
	}
	if err := ValidateBlockedKeywords(keywords); err != nil {
		t.Fatalf("ValidateBlockedKeywords() rejected boundary policy: %v", err)
	}
}

func TestComputeStreamHoldbackIsClampedToHalfBuffer(t *testing.T) {
	pol := &domain.GuardrailPolicy{
		BlockedKeywords: []string{strings.Repeat("x", maxBlockedKeywordLength)},
	}
	if got := normalizeBlockedKeywords([]string{strings.Repeat("x", maxBlockedKeywordLength+1)}); len(got) != 0 {
		t.Fatalf("oversized legacy keyword was not dropped: %#v", got)
	}
	if got := computeStreamHoldback(pol); got > maxStreamBufferBytes/2 {
		t.Fatalf("computeStreamHoldback() = %d, want <= %d", got, maxStreamBufferBytes/2)
	}

	redactor := NewStreamRedactor(pol)
	if redactor == nil {
		t.Fatal("expected stream redactor for bounded legacy keyword policy")
	}
	if redactor.overlapBytes > maxStreamBufferBytes/2 {
		t.Fatalf("redactor overlapBytes = %d, want <= %d", redactor.overlapBytes, maxStreamBufferBytes/2)
	}
	if redactor.maxBufBytes > maxStreamBufferBytes {
		t.Fatalf("redactor maxBufBytes = %d, want <= %d", redactor.maxBufBytes, maxStreamBufferBytes)
	}
}

func TestNormalizeGuardrailPolicyLowercasesAndDeduplicatesKeywords(t *testing.T) {
	pol := &domain.GuardrailPolicy{BlockedKeywords: []string{"Secret", "secret", "  ", "Other"}}
	normalized := normalizeGuardrailPolicy(pol)
	if got, want := normalized.BlockedKeywords, []string{"secret", "other"}; !equalStrings(got, want) {
		t.Fatalf("normalized keywords = %v, want %v", got, want)
	}
	if pol.BlockedKeywords[0] != "Secret" {
		t.Fatal("normalizeGuardrailPolicy mutated the caller policy")
	}
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
