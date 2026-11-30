package groq

import (
	"testing"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
)

func TestToGroqRequest_DisabledReasoningEffort(t *testing.T) {
	cases := []struct {
		model  string
		effort string
		want   string
	}{
		{model: "qwen/qwen3.8-27b", effort: "none", want: "none"},
		{model: "openai/gpt-oss-20b", effort: "none", want: "low"},
		{model: "openai/gpt-oss-120b", effort: "off", want: "low"},
		{model: "allam-2-7b", effort: "none", want: ""},
		{model: "llama-3.3-70b-versatile", effort: "disabled", want: ""},
	}
	for _, tc := range cases {
		got := toGroqChatRequest(tc.model, &domain.CanonicalChatRequest{
			Model:           tc.model,
			ReasoningEffort: tc.effort,
			Messages:        []domain.CanonicalMessage{{Role: "user", Content: "hi"}},
		}, false)
		if tc.want == "" {
			if got.ReasoningEffort != nil {
				t.Fatalf("model=%s effort=%s: expected nil ReasoningEffort, got %q", tc.model, tc.effort, *got.ReasoningEffort)
			}
			continue
		}
		if got.ReasoningEffort == nil || *got.ReasoningEffort != tc.want {
			t.Fatalf("model=%s effort=%s: expected ReasoningEffort=%q, got %v", tc.model, tc.effort, tc.want, got.ReasoningEffort)
		}
	}
}
