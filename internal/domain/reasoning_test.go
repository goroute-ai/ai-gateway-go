package domain_test

import (
	"testing"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
)

func TestIsOpenAIReasoningModel(t *testing.T) {
	t.Parallel()

	cases := []struct {
		model string
		want  bool
	}{
		{model: "o1", want: true},
		{model: "o1-mini", want: true},
		{model: "o1-preview", want: true},
		{model: "o3", want: true},
		{model: "o3-mini", want: true},
		{model: "o4-mini", want: true},
		{model: "gpt-5", want: true},
		{model: "gpt-5-mini", want: true},
		{model: "gpt-5-nano", want: true},
		{model: "gpt-5.1", want: true},
		{model: "gpt-5.1-codex", want: true},
		{model: "gpt-5-pro", want: true},
		{model: "gpt-6", want: true},
		{model: "gpt-6-mini", want: true},
		{model: "openai/gpt-5-nano", want: true},
		{model: "openai/o3-mini", want: true},
		{model: "  OpenAI/GPT-5-Nano  ", want: true},
		{model: "my-chat/gpt-5-nano", want: true},
		{model: "gpt-5-chat-latest", want: false},
		{model: "openai/gpt-5-chat-latest", want: false},
		{model: "gpt-5-chat", want: false},
		{model: "gpt-4o", want: false},
		{model: "gpt-4.1", want: false},
		{model: "claude-sonnet-4-5", want: false},
		{model: "gemini-2.5-flash", want: false},
		{model: "", want: false},
		{model: "   ", want: false},
		{model: "openai/", want: false},
	}

	for _, tc := range cases {
		if got := domain.IsOpenAIReasoningModel(tc.model); got != tc.want {
			t.Errorf("IsOpenAIReasoningModel(%q) = %v, want %v", tc.model, got, tc.want)
		}
	}
}
