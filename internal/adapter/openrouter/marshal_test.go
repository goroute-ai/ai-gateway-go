package openrouter

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/openapi/providers"
)

func TestMarshalOpenRouterPayload_ExtraSemantics(t *testing.T) {
	t.Parallel()

	temp := 0.5
	base := toOpenRouterRequest("openai/gpt-4o-mini", &domain.CanonicalChatRequest{
		Model:       "openai/gpt-4o-mini",
		Temperature: &temp,
		Messages:    []domain.CanonicalMessage{{Role: "user", Content: "hello"}},
	}, false)

	raw, err := marshalOpenRouterPayload(base, map[string]any{
		"model":          "evil",
		"messages":       []any{},
		"stream":         true,
		"stream_options": map[string]any{},
		"temperature":    0.99,
		"provider":       map[string]any{"order": []string{"openai", "anthropic"}},
		"seed":           99,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	var got map[string]any
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("unmarshal: %v (raw=%s)", err, string(raw))
	}
	if got["model"] != "openai/gpt-4o-mini" {
		t.Fatalf("model overwritten: %v", got["model"])
	}
	if got["temperature"] != float64(0.5) {
		t.Fatalf("temperature overwritten: %v", got["temperature"])
	}
	for _, denied := range []string{"stream", "stream_options"} {
		if _, exists := got[denied]; exists {
			t.Fatalf("denied key %q leaked into payload", denied)
		}
	}
	if got["seed"] != float64(99) {
		t.Fatalf("seed = %v, want 99", got["seed"])
	}
	if _, ok := got["provider"].(map[string]any); !ok {
		t.Fatalf("provider = %#v, want object", got["provider"])
	}
	// Empty base object edge case.
	emptyRaw, err := marshalOpenRouterPayload(providers.OpenRouterChatCompletionRequest{}, map[string]any{"seed": 1})
	if err != nil {
		t.Fatalf("empty base error: %v", err)
	}
	var emptyGot map[string]any
	if err := json.Unmarshal(emptyRaw, &emptyGot); err != nil || emptyGot["seed"] != float64(1) {
		t.Fatalf("unexpected empty base payload: %s (err=%v)", string(emptyRaw), err)
	}
	// Unmarshalable extra value returns error.
	if _, err := marshalOpenRouterPayload(base, map[string]any{"bad": func() {}}); err == nil {
		t.Fatal("expected error for unmarshalable extra value")
	}
}

func benchmarkOpenRouterRequest() (providers.OpenRouterChatCompletionRequest, map[string]any) {
	msgs := make([]domain.CanonicalMessage, 16)
	long := strings.Repeat("The quick brown fox jumps over the lazy dog. ", 8)
	for i := range msgs {
		role := "user"
		if i%2 == 1 {
			role = "assistant"
		}
		msgs[i] = domain.CanonicalMessage{Role: role, Content: long}
	}
	base := toOpenRouterRequest("openai/gpt-4o-mini", &domain.CanonicalChatRequest{
		Model:    "openai/gpt-4o-mini",
		Messages: msgs,
	}, false)
	extra := map[string]any{
		"seed":     42,
		"stream":   true,
		"provider": map[string]any{"sort": "throughput"},
	}
	return base, extra
}

func BenchmarkMarshalOpenRouterPayload_WithExtra(b *testing.B) {
	base, extra := benchmarkOpenRouterRequest()
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		raw, err := marshalOpenRouterPayload(base, extra)
		if err != nil || len(raw) == 0 {
			b.Fatalf("marshalOpenRouterPayload failed: len=%d err=%v", len(raw), err)
		}
	}
}
