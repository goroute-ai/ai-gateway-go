package domain

import "strings"

// NormalizeProvider normalizes any vendor alias or provider identifier string into GoRoute's canonical ProviderType.
func NormalizeProvider(raw string) ProviderType {
	lower := strings.ToLower(strings.TrimSpace(raw))
	switch lower {
	case "anthropic", "claude":
		return ProviderAnthropic
	case "openai", "chatgpt", "text-completion-openai":
		return ProviderOpenAI
	case "groq":
		return ProviderGroq
	case "openrouter":
		return ProviderOpenRouter
	case "ollama", "ollama_chat":
		return ProviderOllama
	case "gemini", "google", "google_ai", "google-ai", "generativelanguage":
		return ProviderGemini
	default:
		return ProviderType(lower)
	}
}
