package drivers_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/guardrails"
	"github.com/goroute-ai/ai-gateway-go/internal/guardrails/drivers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGenericHTTPAmbiguousHTTP200FailsClosedByDefault(t *testing.T) {
	var payload string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(payload))
	}))
	defer srv.Close()

	drv, err := drivers.NewGenericHTTPDriver(guardrails.DriverConfig{
		EffectiveConfig: map[string]any{"url": srv.URL},
	}, allowLocalClient(t))
	require.NoError(t, err)

	for _, body := range []string{
		"",
		"   ",
		"{}",
		`{"foo":"bar"}`,
		`{"texts":["bad"]}`,
		`{"results":[]}`,
	} {
		payload = body
		_, err := drv.Evaluate(context.Background(), &domain.GuardrailEvalInput{Texts: []string{"hello"}})
		require.Error(t, err, "payload %q must not silently allow", body)
	}
}

func TestGenericHTTPAmbiguousPayloadsWithViolationsAndExplicitSignals(t *testing.T) {
	var payload string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(payload))
	}))
	defer srv.Close()

	drv, err := drivers.NewGenericHTTPDriver(guardrails.DriverConfig{
		EffectiveConfig: map[string]any{"url": srv.URL},
	}, allowLocalClient(t))
	require.NoError(t, err)

	payload = `{"violations":["pii"]}`
	res, err := drv.Evaluate(context.Background(), &domain.GuardrailEvalInput{Texts: []string{"hello"}})
	require.NoError(t, err)
	assert.Equal(t, domain.GuardrailDecisionBlock, res.Decision)
	require.Len(t, res.Violations, 1)

	payload = `{"allowed":true}`
	res, err = drv.Evaluate(context.Background(), &domain.GuardrailEvalInput{Texts: []string{"hello"}})
	require.NoError(t, err)
	assert.Equal(t, domain.GuardrailDecisionAllow, res.Decision)

	payload = `{"flagged":true}`
	res, err = drv.Evaluate(context.Background(), &domain.GuardrailEvalInput{Texts: []string{"hello"}})
	require.NoError(t, err)
	assert.Equal(t, domain.GuardrailDecisionBlock, res.Decision)

	payload = `{"decision":"modify","redacted_text":"clean"}`
	res, err = drv.Evaluate(context.Background(), &domain.GuardrailEvalInput{Texts: []string{"hello"}})
	require.NoError(t, err)
	assert.Equal(t, domain.GuardrailDecisionModify, res.Decision)
	assert.Equal(t, []string{"clean"}, res.ModifiedTexts)
}

func TestGenericHTTPEmpty200AllowRequiresExplicitOptIn(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	drv, err := drivers.NewGenericHTTPDriver(guardrails.DriverConfig{
		EffectiveConfig: map[string]any{
			"url":                   srv.URL,
			"allow_empty_200_allow": true,
		},
	}, allowLocalClient(t))
	require.NoError(t, err)

	res, err := drv.Evaluate(context.Background(), &domain.GuardrailEvalInput{Texts: []string{"hello"}})
	require.NoError(t, err)
	assert.Equal(t, domain.GuardrailDecisionAllow, res.Decision)
}

func TestOpenAIModerationRejectsResultCountMismatch(t *testing.T) {
	var payload string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(payload))
	}))
	defer srv.Close()

	drv, err := drivers.NewOpenAIModerationDriver(guardrails.DriverConfig{
		EffectiveConfig: map[string]any{"base_url": srv.URL, "api_key": "sk-test"},
	}, allowLocalClient(t))
	require.NoError(t, err)

	for _, body := range []string{
		`{"results":[]}`,
		`{"results":[{"flagged":false}]}`,
	} {
		payload = body
		_, err := drv.Evaluate(context.Background(), &domain.GuardrailEvalInput{Texts: []string{"one", "two"}})
		require.Error(t, err, "payload %q must not silently allow", body)
	}

	payload = `{"results":[{"flagged":false},{"flagged":false}]}`
	res, err := drv.Evaluate(context.Background(), &domain.GuardrailEvalInput{Texts: []string{"one", "two"}})
	require.NoError(t, err)
	assert.Equal(t, domain.GuardrailDecisionAllow, res.Decision)
}
