package server_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/server"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
	"github.com/stretchr/testify/require"
)

func TestGuardrailKeywordBoundsRejectedOnAdminAndSimulator(t *testing.T) {
	cfg := config.Default()
	cfg.Auth.MasterAdminKey = "admin_master_secret"
	repo := storage.NewMemoryRepository()
	gw, err := server.New(cfg, repo, nil, http.DefaultClient)
	require.NoError(t, err)
	defer gw.Shutdown(t.Context())
	handler := gw.Handler()

	tooMany := make([]string, 65)
	for i := range tooMany {
		tooMany[i] = "keyword" + strings.Repeat("a", i%6)
	}
	tooLong := []string{strings.Repeat("a", 257)}
	tooLarge := make([]string, 33)
	for i := range tooLarge {
		tooLarge[i] = strings.Repeat(string(rune('a'+i%26)), 256)
	}
	control := []string{"bad\x01keyword"}

	cases := []struct {
		name     string
		keywords []string
		wantCode string
	}{
		{name: "too many", keywords: tooMany, wantCode: "invalid_guardrail_keyword"},
		{name: "too long", keywords: tooLong, wantCode: "invalid_guardrail_keyword"},
		{name: "cumulative too large", keywords: tooLarge, wantCode: "invalid_guardrail_keyword"},
		{name: "control character", keywords: control, wantCode: "invalid_guardrail_keyword"},
	}

	for _, tc := range cases {
		t.Run("set policy "+tc.name, func(t *testing.T) {
			body, err := json.Marshal(map[string]any{"blocked_keywords": tc.keywords})
			require.NoError(t, err)
			req := httptest.NewRequest(http.MethodPost, "/admin/v1/organizations/org_bounds/guardrails", bytes.NewReader(body))
			req.Header.Set("Authorization", "Bearer "+cfg.Auth.MasterAdminKey)
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			require.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
			require.Contains(t, rec.Body.String(), tc.wantCode)
		})

		t.Run("simulate "+tc.name, func(t *testing.T) {
			body, err := json.Marshal(map[string]any{
				"prompt": "hello",
				"policy": map[string]any{"blocked_keywords": tc.keywords},
			})
			require.NoError(t, err)
			req := httptest.NewRequest(http.MethodPost, "/admin/v1/organizations/org_bounds/guardrails/simulate", bytes.NewReader(body))
			req.Header.Set("Authorization", "Bearer "+cfg.Auth.MasterAdminKey)
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			require.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
			require.Contains(t, rec.Body.String(), tc.wantCode)
		})
	}
}
