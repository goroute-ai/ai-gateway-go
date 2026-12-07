package domain

import (
	"math"
	"testing"
)

func TestSanitizeTokenUsageClampsNegativeAndOverflow(t *testing.T) {
	usage := TokenUsage{
		PromptTokens:        -1,
		CompletionTokens:    MaxSafeTokenCount + 1,
		TotalTokens:         math.MaxInt64,
		CachedPromptTokens:  -999999,
		CacheCreationTokens: math.MaxInt32 + 1,
		ReasoningTokens:     math.MaxInt64,
	}
	got, anomaly := SanitizeTokenUsage(&usage)
	if !anomaly {
		t.Fatal("expected anomaly for negative and overflowing usage")
	}
	if got.PromptTokens != 0 || got.CachedPromptTokens != 0 {
		t.Fatalf("negative counters not clamped: %+v", got)
	}
	if got.CompletionTokens != MaxSafeTokenCount {
		t.Fatalf("completion tokens = %d, want %d", got.CompletionTokens, MaxSafeTokenCount)
	}
	if got.TotalTokens < got.PromptTokens+got.CompletionTokens || got.TotalTokens > MaxSafeTokenCount {
		t.Fatalf("total tokens not safely recomputed: %+v", got)
	}
	if got.ReasoningTokens > got.CompletionTokens {
		t.Fatalf("reasoning tokens exceed completion tokens: %+v", got)
	}
}

func TestSanitizeTokenUsageAcceptsCleanUsage(t *testing.T) {
	usage := TokenUsage{PromptTokens: 10, CompletionTokens: 5, TotalTokens: 15}
	got, anomaly := SanitizeTokenUsage(&usage)
	if anomaly || got != usage {
		t.Fatalf("clean usage changed: got=%+v anomaly=%v", got, anomaly)
	}
}

func TestSanitizeTokenUsagePreservesDisjointCacheCreationTokens(t *testing.T) {
	usage := TokenUsage{
		PromptTokens:        10,
		CacheCreationTokens: 4623,
		CompletionTokens:    20,
		TotalTokens:         4653,
	}
	got, anomaly := SanitizeTokenUsage(&usage)
	if anomaly || got != usage {
		t.Fatalf("cache-creation usage unexpectedly modified: got=%+v anomaly=%v", got, anomaly)
	}

	overflow := TokenUsage{
		PromptTokens:        10,
		CacheCreationTokens: MaxSafeTokenCount + 50,
		CompletionTokens:    5,
	}
	gotOverflow, overflowAnomaly := SanitizeTokenUsage(&overflow)
	if !overflowAnomaly || gotOverflow.CacheCreationTokens != MaxSafeTokenCount {
		t.Fatalf("expected CacheCreationTokens clamp to MaxSafeTokenCount, got=%+v anomaly=%v", gotOverflow, overflowAnomaly)
	}
}

func TestSanitizeCostMicrosBounds(t *testing.T) {
	if got, anomaly := SanitizeCostMicros(-1); got != 0 || !anomaly {
		t.Fatalf("negative cost = (%d,%v), want (0,true)", got, anomaly)
	}
	if got, anomaly := SanitizeCostMicros(MaxSafeMicroDollars + 1); got != MaxSafeMicroDollars || !anomaly {
		t.Fatalf("overflow cost = (%d,%v), want (%d,true)", got, anomaly, MaxSafeMicroDollars)
	}
	if got, anomaly := SanitizeCostMicros(42); got != 42 || anomaly {
		t.Fatalf("clean cost = (%d,%v), want (42,false)", got, anomaly)
	}
}
