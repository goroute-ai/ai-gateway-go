package server

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/alicebob/miniredis/v2"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/finops"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

func doAdminJSONForTrailerTest(t *testing.T, ts *httptest.Server, authHeader, method, path string, body any, out any) {
	t.Helper()
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal %s %s: %v", method, path, err)
		}
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(context.Background(), method, ts.URL+path, rdr)
	if err != nil {
		t.Fatalf("new request %s %s: %v", method, path, err)
	}
	req.Header.Set("Authorization", authHeader)
	req.Header.Set("Content-Type", "application/json")
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatalf("do %s %s: %v", method, path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		t.Fatalf("%s %s status=%d body=%s", method, path, resp.StatusCode, string(raw))
	}
	if out != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			t.Fatalf("unmarshal %s %s: %v", method, path, err)
		}
	}
}

func TestStreamingCostTrailerAndExtraContent(t *testing.T) {
	ctx := context.Background()

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1beta/models/gemini-3.5-flash-lite:streamGenerateContent" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		flusher, _ := w.(http.Flusher)
		_, _ = fmt.Fprint(w, "data: {\"responseId\":\"resp-gem-trailer\",\"modelVersion\":\"gemini-3.5-flash-lite\",\"candidates\":[{\"index\":0,\"content\":{\"role\":\"model\",\"parts\":[{\"functionCall\":{\"id\":\"fc_trailer_1\",\"name\":\"get_weather\",\"args\":{\"city\":\"Tokyo\"}},\"thoughtSignature\":\"sig_trailer_999\"}]},\"finishReason\":\"STOP\"}],\"usageMetadata\":{\"promptTokenCount\":1000,\"candidatesTokenCount\":500,\"totalTokenCount\":1500}}\n\n")
		if flusher != nil {
			flusher.Flush()
		}
	}))
	t.Cleanup(upstream.Close)

	cfg := defaultTestConfig()
	redisServer := miniredis.RunT(t)
	cfg.Auth.MasterAdminKey = "test-master-key-streaming-trailer"
	cfg.Security.Network.OutboundSSRF.AllowPrivateNetworks = true
	cfg.Security.Network.OutboundSSRF.AllowInsecureHTTP = true

	repo := storage.NewMemoryRepository()
	redisFabric := storage.NewRedisFabric(redisServer.Addr(), "", 0)
	t.Cleanup(func() { _ = redisFabric.Close() })

	gw, err := New(cfg, repo, redisFabric, nil)
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	gw.StartWorkers(ctx)
	t.Cleanup(func() { _ = gw.Shutdown(context.Background()) })

	ts := httptest.NewServer(gw.Handler())
	t.Cleanup(ts.Close)

	adminAuth := "Bearer " + cfg.Auth.MasterAdminKey

	var org domain.Organization
	doAdminJSONForTrailerTest(t, ts, adminAuth, http.MethodPost, "/admin/v1/organizations", map[string]any{
		"name": "Trailer Org", "slug": "trailer-org",
	}, &org)
	doAdminJSONForTrailerTest(t, ts, adminAuth, http.MethodPost, "/admin/v1/organizations/"+org.ID+"/subscriptions", map[string]any{
		"provider": "gemini", "is_enabled": true,
	}, nil)

	gm := &domain.GlobalModel{
		ID:                    "gemini/gemini-3.5-flash-lite",
		Provider:              domain.ProviderGemini,
		ModelName:             "gemini-3.5-flash-lite",
		DisplayName:           "Gemini 3.5 Flash Lite",
		SupportsStreaming:     true,
		SupportsTools:         true,
		SupportsInference:     true,
		InputCostMicrosPer1M:  1000000, // $1.00 / 1M prompt tokens -> 1000 µ$ for 1000 tok
		OutputCostMicrosPer1M: 2000000, // $2.00 / 1M completion tokens -> 1000 µ$ for 500 tok
		PricingStatus:         domain.PricingStatusVerified,
	}
	if err := repo.UpsertGlobalModel(ctx, gm); err != nil {
		t.Fatalf("upsert global model: %v", err)
	}

	var cred domain.ProviderCredential
	doAdminJSONForTrailerTest(t, ts, adminAuth, http.MethodPost, "/admin/v1/credentials", map[string]any{
		"org_id": org.ID, "provider": "gemini", "name": "gem-trailer-mock", "base_url": upstream.URL, "api_key": "test-gemini-upstream-key",
	}, &cred)

	var grp domain.ModelGroup
	doAdminJSONForTrailerTest(t, ts, adminAuth, http.MethodPost, "/admin/v1/model-groups", map[string]any{
		"org_id": org.ID, "alias": "gemini-trailer-test", "routing_strategy": "weighted-shuffle",
	}, &grp)
	doAdminJSONForTrailerTest(t, ts, adminAuth, http.MethodPost, "/admin/v1/deployments", map[string]any{
		"model_group_id": grp.ID, "global_model_id": gm.ID, "credential_id": cred.ID, "deployment_name": "gem-trailer-dep", "weight": 100,
	}, nil)

	var keyResp struct {
		Key string `json:"raw_key"`
	}
	doAdminJSONForTrailerTest(t, ts, adminAuth, http.MethodPost, "/admin/v1/keys", map[string]any{
		"org_id": org.ID, "name": "trailer-vk", "allowed_models": []string{"gemini-trailer-test"},
	}, &keyResp)

	reqBody := `{"model":"gemini-trailer-test","stream":true,"messages":[{"role":"user","content":"weather in Tokyo?"}]}`
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/v1/chat/completions", strings.NewReader(reqBody))
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	httpReq.Header.Set("Authorization", "Bearer "+keyResp.Key)
	httpReq.Header.Set("Content-Type", "application/json")

	resp, err := ts.Client().Do(httpReq)
	if err != nil {
		t.Fatalf("POST /v1/chat/completions: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("status = %d, body = %s", resp.StatusCode, string(b))
	}
	if got := resp.Header.Get("X-Gateway-Cost-Micros"); got != "" {
		t.Fatalf("expected X-Gateway-Cost-Micros to be sent in trailer, not pre-stream header %q", got)
	}
	if _, announced := resp.Trailer["X-Gateway-Cost-Micros"]; !announced {
		t.Fatalf("expected Trailer header to announce X-Gateway-Cost-Micros, got Trailer=%v Header=%v", resp.Trailer, resp.Header)
	}

	rawStream, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read SSE body to EOF: %v", err)
	}

	gotSig := extractStreamedThoughtSignature(t, rawStream)
	if gotSig != "sig_trailer_999" {
		t.Fatalf("expected streamed extra_content.google.thought_signature=sig_trailer_999, got %q (raw=%s)", gotSig, string(rawStream))
	}

	wantCost := finops.CalculateCostMicros(gm, domain.TokenUsage{
		PromptTokens:     1000,
		CompletionTokens: 500,
		TotalTokens:      1500,
	})
	if wantCost != 2000 {
		t.Fatalf("sanity check wantCost = %d, want 2000", wantCost)
	}
	gotTrailer := strings.TrimSpace(resp.Trailer.Get("X-Gateway-Cost-Micros"))
	if gotTrailer != strconv.FormatInt(wantCost, 10) {
		t.Fatalf("trailer X-Gateway-Cost-Micros = %q, want %d (trailer map=%v)", gotTrailer, wantCost, resp.Trailer)
	}
}

func extractStreamedThoughtSignature(t *testing.T, rawStream []byte) string {
	t.Helper()
	gotSig := ""
	scanner := bufio.NewScanner(bytes.NewReader(rawStream))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		rest, ok := strings.CutPrefix(line, "data:")
		if !ok {
			continue
		}
		payload := strings.TrimSpace(rest)
		if payload == "[DONE]" {
			continue
		}
		var chunk domain.CanonicalStreamChunk
		if err := json.Unmarshal([]byte(payload), &chunk); err != nil {
			t.Fatalf("unmarshal SSE chunk %q: %v", payload, err)
		}
		for _, ch := range chunk.Choices {
			for _, tc := range ch.Delta.ToolCalls {
				if google, ok := tc.ExtraContent["google"].(map[string]any); ok {
					if sig, ok := google["thought_signature"].(string); ok {
						gotSig = sig
					}
				}
			}
		}
	}
	return gotSig
}

func TestCloneSingleStreamChunk_DeepClonesExtraContent(t *testing.T) {
	idx := 0
	orig := domain.CanonicalStreamChunk{
		ID: "chunk-1",
		Choices: []domain.CanonicalStreamChoice{
			{
				Index: 0,
				Delta: domain.CanonicalStreamDelta{
					ToolCalls: []domain.CanonicalToolCall{
						{
							Index: &idx,
							ID:    "tc-1",
							Type:  "function",
							Function: domain.CanonicalFunctionCall{
								Name:      "get_weather",
								Arguments: `{"city":"NYC"}`,
							},
							ExtraContent: map[string]any{
								"google": map[string]any{
									"thought_signature": "sig_orig",
									"tags":              []any{"a", "b"},
									"labels":            map[string]string{"k": "v"},
									"names":             []string{"x", "y"},
								},
							},
						},
					},
				},
			},
		},
	}

	cloned := cloneSingleStreamChunk(orig)
	googleClone := cloned.Choices[0].Delta.ToolCalls[0].ExtraContent["google"].(map[string]any)
	googleClone["thought_signature"] = "sig_mutated"
	googleClone["tags"].([]any)[0] = "mutated"
	googleClone["labels"].(map[string]string)["k"] = "mutated"
	googleClone["names"].([]string)[0] = "mutated"

	googleOrig := orig.Choices[0].Delta.ToolCalls[0].ExtraContent["google"].(map[string]any)
	if googleOrig["thought_signature"] != "sig_orig" {
		t.Fatalf("orig thought_signature mutated: %v", googleOrig["thought_signature"])
	}
	if googleOrig["tags"].([]any)[0] != "a" {
		t.Fatalf("orig tags mutated: %v", googleOrig["tags"])
	}
	if googleOrig["labels"].(map[string]string)["k"] != "v" {
		t.Fatalf("orig labels mutated: %v", googleOrig["labels"])
	}
	if googleOrig["names"].([]string)[0] != "x" {
		t.Fatalf("orig names mutated: %v", googleOrig["names"])
	}
}
