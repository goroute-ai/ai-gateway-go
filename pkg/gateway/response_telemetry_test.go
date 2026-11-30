package gateway_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/goroute-ai/ai-gateway-go/pkg/gateway"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestChatResult_TelemetryHeadersUnpacked(t *testing.T) {
	t.Parallel()

	t.Run("semantic cache hit with similarity, guardrail redaction, and pricing status", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("X-Gateway-Cache", "HIT")
			w.Header().Set("X-Gateway-Cache-Type", "semantic")
			w.Header().Set("X-Gateway-Cache-Similarity", "0.9642")
			w.Header().Set("X-Gateway-Guardrail-Action", "redact")
			w.Header().Set("X-Gateway-Pricing-Status", "verified")
			_, _ = w.Write([]byte(`{"id":"chatcmpl-sem","object":"chat.completion","model":"gpt-4o-mini","provider":"openai","choices":[{"index":0,"message":{"role":"assistant","content":"cached answer"},"finish_reason":"stop"}],"usage":{"prompt_tokens":10,"completion_tokens":4,"total_tokens":14}}`))
		}))
		defer srv.Close()

		res, err := gateway.NewClient(srv.URL, "sk-gw-test").Chat(t.Context(), "rag-fast", "uptime sla?")
		require.NoError(t, err)
		assert.Equal(t, "HIT", res.CacheStatus)
		assert.Equal(t, "semantic", res.CacheType)
		assert.InDelta(t, 0.9642, res.CacheSimilarity, 1e-6)
		assert.Equal(t, "redact", res.GuardrailAction)
		assert.True(t, res.GuardrailRedacted)
		assert.Equal(t, "verified", res.PricingStatus)
	})

	t.Run("output redacted header sets GuardrailRedacted even with audit action and ignores invalid similarity", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("X-Gateway-Cache", "HIT")
			w.Header().Set("X-Gateway-Cache-Type", "exact")
			w.Header().Set("X-Gateway-Cache-Similarity", "1.75")
			w.Header().Set("X-Gateway-Guardrail-Action", "audit")
			w.Header().Set("X-Gateway-Output-Redacted", "true")
			w.Header().Set("X-Gateway-Pricing-Status", "custom")
			_, _ = w.Write([]byte(`{"id":"chatcmpl-exact","object":"chat.completion","model":"gpt-4o-mini","provider":"openai","choices":[{"index":0,"message":{"role":"assistant","content":"[REDACTED_EMAIL]"},"finish_reason":"stop"}],"usage":{"prompt_tokens":8,"completion_tokens":3,"total_tokens":11}}`))
		}))
		defer srv.Close()

		res, err := gateway.NewClient(srv.URL, "sk-gw-test").Chat(t.Context(), "rag-fast", "exact")
		require.NoError(t, err)
		assert.Equal(t, "HIT", res.CacheStatus)
		assert.Equal(t, "exact", res.CacheType)
		assert.Equal(t, 0.0, res.CacheSimilarity, "out-of-range similarity must be ignored")
		assert.Equal(t, "audit", res.GuardrailAction)
		assert.True(t, res.GuardrailRedacted)
		assert.Equal(t, "custom", res.PricingStatus)
	})

	t.Run("streaming response populates guardrail and pricing headers", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/event-stream")
			w.Header().Set("X-Gateway-Guardrail-Action", "redact")
			w.Header().Set("X-Gateway-Pricing-Status", "verified")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("data: {\"id\":\"chatcmpl-s\",\"object\":\"chat.completion.chunk\",\"model\":\"gpt-4o-mini\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"hello\"}}]}\n\n"))
			_, _ = w.Write([]byte("data: [DONE]\n\n"))
		}))
		defer srv.Close()

		res, err := gateway.NewClient(srv.URL, "sk-gw-test").StreamChat(t.Context(), "rag-fast", "hi", nil)
		require.NoError(t, err)
		assert.Equal(t, "redact", res.GuardrailAction)
		assert.True(t, res.GuardrailRedacted)
		assert.Equal(t, "verified", res.PricingStatus)
	})
}
