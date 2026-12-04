package guardrails_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAmbiguousExternalGuardrailHTTP200FailsClosed(t *testing.T) {
	ctx := context.Background()
	var payload atomic.Value
	payload.Store(`{}`)
	webhookSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(payload.Load().(string)))
	}))
	defer webhookSrv.Close()

	lab := newGuardrailLab(t)
	require.NoError(t, lab.repo.CreateGuardrailDefinition(ctx, &domain.GuardrailDefinition{
		ID:         "def-ambiguous-webhook",
		OrgID:      lab.orgID,
		Name:       "ambiguous-webhook",
		Provider:   "generic_http",
		EventHooks: []domain.GuardrailHook{domain.GuardrailHookPreCall},
		Enabled:    true,
		FailOpen:   false,
		Config:     map[string]any{"url": webhookSrv.URL},
	}))

	for _, body := range []string{"", "{}", `{"foo":"bar"}`, `{"texts":["bad"]}`, `{"results":[]}`} {
		payload.Store(body)
		resp, raw := lab.doJSON(http.MethodPost, "/v1/chat/completions", lab.authHeaders, map[string]any{
			"model":    "fast",
			"messages": []map[string]any{{"role": "user", "content": "hello"}},
		}, nil)
		assert.Equal(t, http.StatusServiceUnavailable, resp.StatusCode, "payload %q: %s", body, string(raw))
		assert.Contains(t, string(raw), "guardrail_unavailable")
	}

	// Non-empty violations are an explicit block signal, not an ambiguous allow.
	payload.Store(`{"violations":["pii"]}`)
	resp, raw := lab.doJSON(http.MethodPost, "/v1/chat/completions", lab.authHeaders, map[string]any{
		"model":    "fast",
		"messages": []map[string]any{{"role": "user", "content": "hello"}},
	}, nil)
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode, string(raw))
}
