package domain

const (
	// MaxSafeTokenCount bounds every token counter well below PostgreSQL INT4 max
	// (2,147,483,647) so spend_logs integer columns can never overflow.
	MaxSafeTokenCount = 1_000_000_000

	// MaxSafeMicroDollars bounds financial values below Lua 5.1's 2^53 exact
	// IEEE-754 integer boundary (2^52 micro-dollars is roughly $4.5 billion).
	MaxSafeMicroDollars int64 = 1 << 52

	// MaxSpendEventIdentifierLen bounds spend event and request identifiers accepted
	// by the durable outbox. Migration 0053 widens the physical columns to TEXT but
	// keeps this application-level cap to prevent unbounded fan-out.
	MaxSpendEventIdentifierLen = 128
)

// SanitizeTokenUsage clamps negative, overflowing, or internally inconsistent token
// usage reported by an upstream provider. It returns the sanitized copy and whether
// an anomaly was detected.
func SanitizeTokenUsage(u *TokenUsage) (TokenUsage, bool) {
	if u == nil {
		return TokenUsage{}, false
	}
	out := *u
	anomaly := false
	clamp := func(v *int) {
		if *v < 0 {
			*v = 0
			anomaly = true
		} else if *v > MaxSafeTokenCount {
			*v = MaxSafeTokenCount
			anomaly = true
		}
	}
	clamp(&out.PromptTokens)
	clamp(&out.CompletionTokens)
	clamp(&out.TotalTokens)
	clamp(&out.CachedPromptTokens)
	clamp(&out.CacheCreationTokens)
	clamp(&out.ReasoningTokens)

	if out.CachedPromptTokens > out.PromptTokens {
		out.CachedPromptTokens = out.PromptTokens
		anomaly = true
	}
	if out.ReasoningTokens > out.CompletionTokens {
		out.ReasoningTokens = out.CompletionTokens
		anomaly = true
	}

	// CacheCreationTokens are disjoint from PromptTokens on Anthropic cache writes
	// and billed additively in finops.CalculateCostMicros, so include them in TotalTokens.
	total := int64(out.PromptTokens) + int64(out.CacheCreationTokens) + int64(out.CompletionTokens)
	if total > MaxSafeTokenCount {
		total = MaxSafeTokenCount
		anomaly = true
	}
	if int64(out.TotalTokens) < total {
		out.TotalTokens = int(total)
		anomaly = true
	} else if int64(out.TotalTokens) > MaxSafeTokenCount {
		out.TotalTokens = int(total)
		anomaly = true
	}
	return out, anomaly
}

// SanitizeCostMicros clamps a cost to the non-negative, Lua-safe integer range.
func SanitizeCostMicros(cost int64) (int64, bool) {
	if cost < 0 {
		return 0, true
	}
	if cost > MaxSafeMicroDollars {
		return MaxSafeMicroDollars, true
	}
	return cost, false
}

// AddSafeMicroDollars saturating-adds two non-negative micro-dollar amounts,
// clamping at MaxSafeMicroDollars and treating negative inputs as zero.
func AddSafeMicroDollars(base, delta int64) int64 {
	if base < 0 {
		base = 0
	}
	if delta < 0 {
		delta = 0
	}
	if base > MaxSafeMicroDollars-delta {
		return MaxSafeMicroDollars
	}
	return base + delta
}
