package guardrails

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
)

func TestValidateBlockedPatterns_LimitsCountNFAComplexityAndDoesNotPolluteCache(t *testing.T) {
	// 1. Pattern count cap
	tooMany := make([]string, maxBlockedPatterns+1)
	for i := range tooMany {
		tooMany[i] = fmt.Sprintf("word_%d", i)
	}
	if err := ValidateBlockedPatterns(tooMany); err == nil {
		t.Fatalf("expected error when blocked_patterns exceeds max count %d", maxBlockedPatterns)
	}

	// 2. Mega-NFA bounded quantifier cap (passes regexp/syntax parse, exceeds 4096 NFA instructions)
	if err := ValidateBlockedPatterns([]string{`a{0,500}b{0,500}c{0,500}d{0,500}e{0,500}`}); err == nil || !strings.Contains(err.Error(), "NFA complexity") {
		t.Fatalf("expected NFA complexity rejection, got %v", err)
	}

	// 3. ValidateBlockedPatterns must not insert ephemeral simulation patterns into compiledPatternCache
	ephemeral := "ephemeral_sim_pattern_unique_987654321"
	if err := ValidateBlockedPatterns([]string{ephemeral}); err != nil {
		t.Fatalf("expected valid pattern, got %v", err)
	}
	if _, cached := compiledPatternCache.load(ephemeral); cached {
		t.Fatalf("ValidateBlockedPatterns should not pollute shared compiledPatternCache")
	}

	// 4. Bounded cache evicts when full
	for i := 0; i < maxCompiledPatternCacheEntries+25; i++ {
		pat := fmt.Sprintf("bounded_pat_%d", i)
		if _, err := compileCachedPattern(pat); err != nil {
			t.Fatalf("compileCachedPattern(%q): %v", pat, err)
		}
	}
	compiledPatternCache.mu.RLock()
	size := len(compiledPatternCache.entries)
	compiledPatternCache.mu.RUnlock()
	if size > maxCompiledPatternCacheEntries {
		t.Fatalf("compiledPatternCache size = %d, exceeds bound %d", size, maxCompiledPatternCacheEntries)
	}
}

func TestEvaluateWithPolicy_UncachedContextDoesNotPolluteCache(t *testing.T) {
	eng := NewEngine(nil)
	simPatIn := "sim_uncached_input_unique_88421"
	simPatOut := "sim_uncached_output_unique_88422"

	pol := &domain.GuardrailPolicy{
		OrgID:           "org_sim",
		BlockedPatterns: []string{simPatIn, simPatOut},
	}

	simCtx := WithUncachedPatternCompilation(context.Background())

	// Input simulation must still match and block, without caching
	_, err := eng.EvaluateInputWithPolicy(simCtx, pol, &domain.CanonicalChatRequest{
		Messages: []domain.CanonicalMessage{{Role: "user", Content: "contains " + simPatIn}},
	})
	if err == nil {
		t.Fatalf("expected input simulation to match blocked pattern")
	}
	if _, cached := compiledPatternCache.load(simPatIn); cached {
		t.Fatalf("WithUncachedPatternCompilation polluted compiledPatternCache on input evaluation")
	}

	// Output simulation must still match and block, without caching
	_, err = eng.EvaluateOutputWithPolicy(simCtx, pol, &domain.CanonicalChatResponse{
		Choices: []domain.CanonicalChoice{{Message: domain.CanonicalMessage{Role: "assistant", Content: "contains " + simPatOut}}},
	})
	if err == nil {
		t.Fatalf("expected output simulation to match blocked pattern")
	}
	if _, cached := compiledPatternCache.load(simPatOut); cached {
		t.Fatalf("WithUncachedPatternCompilation polluted compiledPatternCache on output evaluation")
	}
}
