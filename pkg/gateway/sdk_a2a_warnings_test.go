package gateway

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/logger"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type sdkCapturedRecord struct {
	level          slog.Level
	msg            string
	requestIDCount int
}

type sdkCaptureHandler struct {
	mu      sync.Mutex
	records []sdkCapturedRecord
}

func (h *sdkCaptureHandler) Enabled(context.Context, slog.Level) bool { return true }

func (h *sdkCaptureHandler) Handle(_ context.Context, r slog.Record) error {
	reqIDCount := 0
	r.Attrs(func(a slog.Attr) bool {
		if a.Key == "request_id" {
			reqIDCount++
		}
		return true
	})
	h.mu.Lock()
	h.records = append(h.records, sdkCapturedRecord{
		level:          r.Level,
		msg:            r.Message,
		requestIDCount: reqIDCount,
	})
	h.mu.Unlock()
	return nil
}

func (h *sdkCaptureHandler) WithAttrs([]slog.Attr) slog.Handler { return h }

func (h *sdkCaptureHandler) WithGroup(string) slog.Handler { return h }

func (h *sdkCaptureHandler) snapshot() []sdkCapturedRecord {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]sdkCapturedRecord, len(h.records))
	copy(out, h.records)
	return out
}

func TestEmbeddedSDKZeroWarningsAndSingleRequestID(t *testing.T) {
	orig := logger.L()
	t.Cleanup(func() { logger.SetGlobal(orig) })

	mockUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":      "chatcmpl-sdk-test",
			"object":  "chat.completion",
			"created": 1700000000,
			"model":   "gpt-4o-mini",
			"choices": []map[string]any{
				{
					"index": 0,
					"message": map[string]any{
						"role":    "assistant",
						"content": "Go is a statically typed compiled language.",
					},
					"finish_reason": "stop",
				},
			},
			"usage": map[string]any{
				"prompt_tokens":     7,
				"completion_tokens": 8,
				"total_tokens":      15,
			},
		})
	}))
	defer mockUpstream.Close()

	capHandler := &sdkCaptureHandler{}
	gw, err := New(
		WithLogger(slog.New(capHandler)),
		WithModelList(ModelEntry{
			ModelName: "fast",
			Model:     "openai/gpt-4o-mini",
			APIBase:   mockUpstream.URL,
			APIKey:    "test-sdk-openai-key",
		}),
	)
	require.NoError(t, err)
	defer gw.Close()

	res, err := gw.Chat(context.Background(), "fast", "Explain Go in one sentence.")
	require.NoError(t, err)
	assert.Equal(t, "Go is a statically typed compiled language.", res.Content)

	// Wait across >3x the default 50ms A2A StreamPublishInterval to prove no periodic WARN spam occurs.
	time.Sleep(160 * time.Millisecond)

	gw.Close()

	foundInferenceCompleted := false
	for _, rec := range capHandler.snapshot() {
		assert.Less(t, rec.level, slog.LevelWarn, "embedded SDK emitted unexpected warning/error log: %q", rec.msg)
		if rec.msg == "Inference completed" {
			foundInferenceCompleted = true
			assert.Equal(t, 1, rec.requestIDCount, "Inference completed log must emit request_id exactly once")
		}
	}
	assert.True(t, foundInferenceCompleted, "expected Inference completed INFO log record")
}

func TestWithA2ADisablesEmbeddedA2AAndRejectsRemote(t *testing.T) {
	orig := logger.L()
	t.Cleanup(func() { logger.SetGlobal(orig) })

	_, err := New(
		WithRemote("https://gateway.example.com", "sk-gw-synthetic-remote-test"),
		WithA2A(false),
	)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "WithA2A")

	capHandler := &sdkCaptureHandler{}
	gw, err := New(
		WithLogger(slog.New(capHandler)),
		WithA2A(false),
		WithModelList(ModelEntry{
			ModelName: "fast",
			Model:     "openai/gpt-4o-mini",
			APIKey:    "test-sdk-a2a-disabled-key",
		}),
	)
	require.NoError(t, err)
	defer gw.Close()

	// Confirm zero startup or background warnings before probing the disabled A2A endpoint.
	time.Sleep(100 * time.Millisecond)
	for _, rec := range capHandler.snapshot() {
		assert.Less(t, rec.level, slog.LevelWarn, "embedded SDK with WithA2A(false) emitted unexpected warning/error: %q", rec.msg)
	}

	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, gw.baseURL+"/.well-known/agent-card.json", nil)
	require.NoError(t, err)
	resp, err := gw.httpClient.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusNotFound, resp.StatusCode)
}
