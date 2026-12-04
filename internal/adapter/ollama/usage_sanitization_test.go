package ollama

import (
	"testing"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/openapi/providers"
)

func TestExtractTokenUsageSanitizesNegativeProviderValues(t *testing.T) {
	usage := extractTokenUsage(providers.OllamaUsage{
		PromptTokens:     -5,
		CompletionTokens: -7,
		TotalTokens:      -12,
	})
	if usage != (domain.TokenUsage{}) {
		t.Fatalf("expected negative usage to clamp to zero, got %+v", usage)
	}

	overflow := extractTokenUsage(providers.OllamaUsage{
		PromptTokens:     domain.MaxSafeTokenCount + 10,
		CompletionTokens: 1,
		TotalTokens:      domain.MaxSafeTokenCount + 11,
	})
	if overflow.PromptTokens != domain.MaxSafeTokenCount || overflow.TotalTokens > domain.MaxSafeTokenCount {
		t.Fatalf("expected overflow to clamp, got %+v", overflow)
	}
}
