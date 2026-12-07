package domain_test

import (
	"slices"
	"testing"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
)

func TestNormalizeProvider(t *testing.T) {
	t.Parallel()

	cases := []struct {
		raw  string
		want domain.ProviderType
	}{
		{raw: "openai", want: domain.ProviderOpenAI},
		{raw: " ChatGPT ", want: domain.ProviderOpenAI},
		{raw: "text-completion-openai", want: domain.ProviderOpenAI},
		{raw: "claude", want: domain.ProviderAnthropic},
		{raw: "anthropic", want: domain.ProviderAnthropic},
		{raw: "groq", want: domain.ProviderGroq},
		{raw: "openrouter", want: domain.ProviderOpenRouter},
		{raw: "ollama_chat", want: domain.ProviderOllama},
		{raw: "google-ai", want: domain.ProviderGemini},
		{raw: "generativelanguage", want: domain.ProviderGemini},
		{raw: "CustomVendor", want: domain.ProviderType("customvendor")},
	}
	for _, tc := range cases {
		if got := domain.NormalizeProvider(tc.raw); got != tc.want {
			t.Errorf("NormalizeProvider(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}
}

func TestSmartAliasesDefensiveCopy(t *testing.T) {
	t.Parallel()

	want := []string{"auto", "fast", "reasoning", "coding"}
	got := domain.SmartAliases()
	if !slices.Equal(got, want) {
		t.Fatalf("SmartAliases() = %v, want %v", got, want)
	}
	for _, alias := range want {
		if !domain.IsSmartAlias(alias) {
			t.Errorf("IsSmartAlias(%q) = false, want true", alias)
		}
	}
	if domain.IsSmartAlias("gpt-4o") {
		t.Errorf("IsSmartAlias(gpt-4o) = true, want false")
	}

	got[0] = "mutated"
	if !domain.IsSmartAlias("auto") || domain.IsSmartAlias("mutated") {
		t.Fatalf("mutating SmartAliases() slice corrupted package state")
	}
	if !slices.Equal(domain.SmartAliases(), want) {
		t.Fatalf("SmartAliases() after mutation = %v, want %v", domain.SmartAliases(), want)
	}
}
