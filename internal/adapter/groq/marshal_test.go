package groq

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/openapi/providers"
)

func assertBaseModelUnchanged(t *testing.T, raw []byte) {
	t.Helper()
	var got map[string]any
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if got["model"] != "llama-3.1-8b-instant" {
		t.Fatalf("model = %v", got["model"])
	}
}

func assertMergedGroqPayload(t *testing.T, raw []byte) {
	t.Helper()
	var got map[string]any
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("unmarshal: %v (raw=%s)", err, string(raw))
	}
	if got["model"] != "llama-3.1-8b-instant" {
		t.Fatalf("model overwritten: %v", got["model"])
	}
	if got["temperature"] != float64(0.2) {
		t.Fatalf("temperature overwritten: %v", got["temperature"])
	}
	for _, denied := range []string{"stream", "stream_options", "logprobs", "top_logprobs", "logit_bias", "service_tier"} {
		if _, exists := got[denied]; exists {
			t.Fatalf("denied key %q leaked into payload", denied)
		}
	}
	if got["seed"] != float64(42) {
		t.Fatalf("seed = %v, want 42", got["seed"])
	}
	if v, exists := got["null_opt"]; !exists || v != nil {
		t.Fatalf("null_opt = (%v, %v), want (nil, true)", v, exists)
	}
	nested, ok := got["nested_opt"].(map[string]any)
	if !ok || nested["a"] != `b"c` {
		t.Fatalf("nested_opt = %#v", got["nested_opt"])
	}
}

func assertDeniedKeysOmitted(t *testing.T, raw []byte) {
	t.Helper()
	var got map[string]any
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if _, exists := got["service_tier"]; exists {
		t.Fatal("service_tier leaked")
	}
}

func assertEmptyObjectSplice(t *testing.T, raw []byte) {
	t.Helper()
	if string(raw) != `{"seed":7}` {
		t.Fatalf("got %s, want {\"seed\":7}", string(raw))
	}
}

func TestMarshalGroqPayload_ExtraSemantics(t *testing.T) {
	t.Parallel()

	temp := 0.2
	base := toGroqChatRequest("llama-3.1-8b-instant", &domain.CanonicalChatRequest{
		Model:       "llama-3.1-8b-instant",
		Temperature: &temp,
		Messages:    []domain.CanonicalMessage{{Role: "user", Content: "hello"}},
	}, false)

	tests := []struct {
		name    string
		base    any
		extra   map[string]any
		wantErr bool
		check   func(t *testing.T, raw []byte)
	}{
		{
			name:  "nil extra returns base unchanged",
			base:  base,
			extra: nil,
			check: assertBaseModelUnchanged,
		},
		{
			name: "denylist and existing keys are not overwritten while new keys are merged",
			base: base,
			extra: map[string]any{
				"model":          "evil",
				"messages":       []any{},
				"stream":         true,
				"stream_options": map[string]any{},
				"logprobs":       true,
				"top_logprobs":   2,
				"logit_bias":     map[string]any{"1": 1},
				"service_tier":   "auto",
				"temperature":    0.99,
				"seed":           42,
				"null_opt":       nil,
				"nested_opt":     map[string]any{"a": "b\"c"},
			},
			check: assertMergedGroqPayload,
		},
		{
			name:  "only denied keys leaves base untouched",
			base:  base,
			extra: map[string]any{"service_tier": "auto", "logprobs": true},
			check: assertDeniedKeysOmitted,
		},
		{
			name:  "empty base object splices without leading comma",
			base:  struct{}{},
			extra: map[string]any{"seed": 7},
			check: assertEmptyObjectSplice,
		},
		{
			name:    "unmarshalable extra returns error",
			base:    base,
			extra:   map[string]any{"bad": func() {}},
			wantErr: true,
		},
		{
			name:    "non-object base returns error",
			base:    "not-an-object",
			extra:   map[string]any{"seed": 1},
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			raw, err := marshalGroqPayload(tc.base, tc.extra)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got %s", string(raw))
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			tc.check(t, raw)
		})
	}
}

func benchmarkGroqRequest() (providers.GroqChatCompletionRequest, map[string]any) {
	msgs := make([]domain.CanonicalMessage, 16)
	long := strings.Repeat("The quick brown fox jumps over the lazy dog. ", 8)
	for i := range msgs {
		role := "user"
		if i%2 == 1 {
			role = "assistant"
		}
		msgs[i] = domain.CanonicalMessage{Role: role, Content: long}
	}
	base := toGroqChatRequest("llama-3.1-8b-instant", &domain.CanonicalChatRequest{
		Model:    "llama-3.1-8b-instant",
		Messages: msgs,
	}, false)
	extra := map[string]any{
		"seed":         42,
		"service_tier": "auto",
		"custom_flag":  true,
	}
	return base, extra
}

func BenchmarkMarshalGroqPayload_WithExtra(b *testing.B) {
	base, extra := benchmarkGroqRequest()
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		raw, err := marshalGroqPayload(base, extra)
		if err != nil || len(raw) == 0 {
			b.Fatalf("marshalGroqPayload failed: len=%d err=%v", len(raw), err)
		}
	}
}
