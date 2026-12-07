// Sanitization tests verify that non-OpenAI wire providers (such as Google
// Gemini and Anthropic) strip OpenAI-only extra parameters while preserving
// provider-supported fields.

package router

import (
	"slices"
	"testing"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
)

func TestSanitizeRequestForDeployment_GeminiStripsOpenAIOnlyExtraParams(t *testing.T) {
	req := &domain.CanonicalChatRequest{
		Model: "gemini-2.5-flash",
		Messages: []domain.CanonicalMessage{
			{Role: "user", Content: "Hello"},
		},
		ExtraParams: map[string]any{
			"store":        true,
			"service_tier": "default",
			"logit_bias":   map[string]int{"1": 2},
			"top_k":        40,
		},
	}
	dep := &domain.Deployment{
		GlobalModel: &domain.GlobalModel{
			ID:        "gemini/gemini-2.5-flash",
			Provider:  domain.ProviderGemini,
			ModelName: "gemini-2.5-flash",
			Capabilities: domain.ModelCapabilities{
				Streaming:         domain.CapabilitySupported,
				Tools:             domain.CapabilitySupported,
				Vision:            domain.CapabilitySupported,
				Reasoning:         domain.CapabilitySupported,
				StructuredOutputs: domain.CapabilitySupported,
			},
		},
	}

	sanitized, dropped := sanitizeRequestForDeployment(req, dep, true)
	for _, stripped := range []string{"logit_bias", "service_tier", "store"} {
		if _, exists := sanitized.ExtraParams[stripped]; exists {
			t.Fatalf("expected OpenAI-only extra param %q to be stripped for Gemini", stripped)
		}
		if !slices.Contains(dropped, stripped) {
			t.Fatalf("expected %q in dropped list, got %v", stripped, dropped)
		}
	}
	if sanitized.ExtraParams["top_k"] != 40 {
		t.Fatalf("expected non-OpenAI-only extra param top_k preserved, got %#v", sanitized.ExtraParams["top_k"])
	}
}

func TestSanitizeRequestForDeployment_OpenAIReasoningStripsSamplingParams(t *testing.T) {
	t.Parallel()

	newReq := func() *domain.CanonicalChatRequest {
		temp := 0.7
		topP := 0.9
		return &domain.CanonicalChatRequest{
			Model: "gpt-5-nano",
			Messages: []domain.CanonicalMessage{
				{Role: "user", Content: "Hello"},
			},
			Temperature: &temp,
			TopP:        &topP,
		}
	}

	depNano := &domain.Deployment{
		GlobalModel: &domain.GlobalModel{
			ID:        "openai/gpt-5-nano",
			Provider:  domain.ProviderOpenAI,
			ModelName: "gpt-5-nano",
			Capabilities: domain.ModelCapabilities{
				Streaming:         domain.CapabilitySupported,
				Tools:             domain.CapabilitySupported,
				Reasoning:         domain.CapabilitySupported,
				StructuredOutputs: domain.CapabilitySupported,
			},
		},
	}

	for _, dropEnabled := range []bool{false, true} {
		name := "dropEnabled=false"
		if dropEnabled {
			name = "dropEnabled=true"
		}
		t.Run("gpt-5-nano "+name, func(t *testing.T) {
			req := newReq()
			sanitized, dropped := sanitizeRequestForDeployment(req, depNano, dropEnabled)
			if sanitized.Temperature != nil {
				t.Fatalf("expected Temperature stripped for gpt-5-nano, got %v", *sanitized.Temperature)
			}
			if sanitized.TopP != nil {
				t.Fatalf("expected TopP stripped for gpt-5-nano, got %v", *sanitized.TopP)
			}
			wantDropped := []string{"temperature", "top_p"}
			if !slices.Equal(dropped, wantDropped) {
				t.Fatalf("dropped = %v, want %v (no duplicates)", dropped, wantDropped)
			}
			if req.Temperature == nil || req.TopP == nil {
				t.Fatalf("expected caller request not to be mutated")
			}
		})
	}

	depChatLatest := &domain.Deployment{
		GlobalModel: &domain.GlobalModel{
			ID:        "openai/gpt-5-chat-latest",
			Provider:  domain.ProviderOpenAI,
			ModelName: "gpt-5-chat-latest",
			Capabilities: domain.ModelCapabilities{
				Streaming:         domain.CapabilitySupported,
				Tools:             domain.CapabilitySupported,
				Reasoning:         domain.CapabilityUnsupported,
				StructuredOutputs: domain.CapabilitySupported,
			},
		},
	}

	for _, dropEnabled := range []bool{false, true} {
		name := "dropEnabled=false"
		if dropEnabled {
			name = "dropEnabled=true"
		}
		t.Run("gpt-5-chat-latest "+name, func(t *testing.T) {
			req := newReq()
			sanitized, dropped := sanitizeRequestForDeployment(req, depChatLatest, dropEnabled)
			if sanitized.Temperature == nil || *sanitized.Temperature != 0.7 {
				t.Fatalf("expected Temperature preserved for gpt-5-chat-latest, got %v", sanitized.Temperature)
			}
			if sanitized.TopP == nil || *sanitized.TopP != 0.9 {
				t.Fatalf("expected TopP preserved for gpt-5-chat-latest, got %v", sanitized.TopP)
			}
			if len(dropped) != 0 {
				t.Fatalf("expected no dropped params for gpt-5-chat-latest, got %v", dropped)
			}
		})
	}
}
