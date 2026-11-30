package gateway_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/goroute-ai/ai-gateway-go/pkg/gateway"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRequestOptions_ExtraParamsAndThinkingBudget(t *testing.T) {
	t.Parallel()

	var captured map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		captured = nil
		_ = json.NewDecoder(r.Body).Decode(&captured)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"chatcmpl-1","object":"chat.completion","model":"gemini-2.5-flash","provider":"gemini","choices":[{"index":0,"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}],"usage":{"prompt_tokens":4,"completion_tokens":2,"total_tokens":6}}`))
	}))
	defer srv.Close()

	client := gateway.NewClient(srv.URL, "sk-gw-test")

	// 1. WithExtraParams clones caller map and WithThinkingBudget(0) sets thinking_budget=0.
	extras := map[string]any{"top_k": 32, "seed": 7}
	opt := gateway.WithExtraParams(extras)
	extras["top_k"] = 999 // Mutating caller map after constructing option must not leak.

	_, err := client.Chat(t.Context(), "gemini-2.5-flash", "hi", opt, gateway.WithThinkingBudget(0))
	require.NoError(t, err)
	ep, ok := captured["extra_params"].(map[string]any)
	require.True(t, ok, "expected extra_params in payload: %+v", captured)
	assert.Equal(t, float64(32), ep["top_k"])
	assert.Equal(t, float64(7), ep["seed"])
	assert.Equal(t, float64(0), ep["thinking_budget"])

	// 2. ChatWithMessages forwards ChatRequest.ExtraParams and lets options override individual keys.
	_, err = client.ChatWithMessages(t.Context(), gateway.ChatRequest{
		Model:       "gemini-2.5-flash",
		Messages:    []gateway.Message{{Role: "user", Content: "hi"}},
		ExtraParams: map[string]any{"seed": 11, "thinking_budget": 1024},
	}, gateway.WithThinkingBudget(0))
	require.NoError(t, err)
	ep, ok = captured["extra_params"].(map[string]any)
	require.True(t, ok)
	assert.Equal(t, float64(11), ep["seed"])
	assert.Equal(t, float64(0), ep["thinking_budget"])

	// 3. Negative thinking budget is ignored.
	_, err = client.Chat(t.Context(), "gemini-2.5-flash", "hi", gateway.WithThinkingBudget(-1))
	require.NoError(t, err)
	_, hasEP := captured["extra_params"]
	assert.False(t, hasEP, "negative thinking budget must not emit extra_params")
}
