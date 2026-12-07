package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

func TestMapAnthropicToolChoice(t *testing.T) {
	t.Parallel()
	if got := mapAnthropicToolChoice(map[string]any{"type": "auto"}); got != "auto" {
		t.Fatalf("auto -> %#v, want \"auto\"", got)
	}
	if got := mapAnthropicToolChoice(map[string]any{"type": "any"}); got != "required" {
		t.Fatalf("any -> %#v, want \"required\"", got)
	}
	if got := mapAnthropicToolChoice(map[string]any{"type": "none"}); got != "none" {
		t.Fatalf("none -> %#v, want \"none\"", got)
	}
	toolGot, _ := mapAnthropicToolChoice(map[string]any{"type": "tool", "name": "weather.get"}).(map[string]any)
	fn, _ := toolGot["function"].(map[string]any)
	if toolGot["type"] != "function" || fn["name"] != "weather.get" {
		t.Fatalf("tool -> %#v, want canonical function choice", toolGot)
	}
	withExtra := map[string]any{"type": "tool", "name": "weather.get", "disable_parallel_tool_use": true}
	preserved, _ := mapAnthropicToolChoice(withExtra).(map[string]any)
	if preserved["type"] != "tool" || preserved["disable_parallel_tool_use"] != true {
		t.Fatalf("disable_parallel_tool_use choice not preserved: %#v", preserved)
	}
}

func TestResolveAnthropicMessagesReasoningEffort(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name         string
		thinking     map[string]any
		outputConfig map[string]any
		want         string
	}{
		{name: "nil_inputs", want: ""},
		{name: "disabled", thinking: map[string]any{"type": "disabled"}, outputConfig: map[string]any{"effort": "high"}, want: "none"},
		{name: "adaptive_default", thinking: map[string]any{"type": "adaptive"}, want: "medium"},
		{name: "adaptive_high", thinking: map[string]any{"type": "adaptive"}, outputConfig: map[string]any{"effort": "HIGH"}, want: "high"},
		{name: "enabled_budget_1024", thinking: map[string]any{"type": "enabled", "budget_tokens": float64(1024)}, want: "minimal"},
		{name: "enabled_budget_2048", thinking: map[string]any{"type": "enabled", "budget_tokens": float64(2048)}, want: "low"},
		{name: "enabled_budget_4096", thinking: map[string]any{"type": "enabled", "budget_tokens": float64(4096)}, want: "medium"},
		{name: "enabled_budget_8192", thinking: map[string]any{"type": "enabled", "budget_tokens": float64(8192)}, want: "high"},
		{name: "enabled_budget_16384", thinking: map[string]any{"type": "enabled", "budget_tokens": float64(16384)}, want: "max"},
		{name: "output_config_only", outputConfig: map[string]any{"effort": "low"}, want: "low"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := resolveAnthropicMessagesReasoningEffort(tc.thinking, tc.outputConfig); got != tc.want {
				t.Fatalf("resolveAnthropicMessagesReasoningEffort() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestToAnthropicResponse_ThinkingAndPromptCacheUsage(t *testing.T) {
	t.Parallel()
	resp := &domain.CanonicalChatResponse{
		ID:    "chatcmpl-abc",
		Model: "claude-opus-5-5",
		Choices: []domain.CanonicalChoice{
			{
				Index: 0,
				Message: domain.CanonicalMessage{
					Role:             "assistant",
					ReasoningContent: "step-by-step reasoning",
					Content:          "437",
				},
				FinishReason: "stop",
			},
		},
		Usage: domain.TokenUsage{
			PromptTokens:        4633,
			CachedPromptTokens:  4623,
			CacheCreationTokens: 120,
			CompletionTokens:    25,
			TotalTokens:         4778,
		},
	}

	got := toAnthropicResponse(resp, "claude-opus-5-5")
	blocks, ok := got["content"].([]map[string]any)
	if !ok || len(blocks) != 2 {
		t.Fatalf("expected 2 content blocks (thinking + text), got %#v", got["content"])
	}
	if blocks[0]["type"] != "thinking" || blocks[0]["thinking"] != "step-by-step reasoning" {
		t.Fatalf("unexpected first block: %#v", blocks[0])
	}
	if blocks[1]["type"] != "text" || blocks[1]["text"] != "437" {
		t.Fatalf("unexpected second block: %#v", blocks[1])
	}
	usage, ok := got["usage"].(map[string]int)
	if !ok {
		t.Fatalf("expected usage map[string]int, got %T", got["usage"])
	}
	if usage["input_tokens"] != 10 || usage["output_tokens"] != 25 || usage["cache_read_input_tokens"] != 4623 || usage["cache_creation_input_tokens"] != 120 {
		t.Fatalf("unexpected anthropic usage: %#v", usage)
	}
}

func TestResolveAnthropicStreamUsage(t *testing.T) {
	t.Parallel()
	upstream := &domain.TokenUsage{
		PromptTokens:        10,
		CacheCreationTokens: 4623,
		CachedPromptTokens:  0,
		CompletionTokens:    18,
		ReasoningTokens:     9,
		TotalTokens:         4651,
	}
	got := resolveAnthropicStreamUsage(upstream, 500, 3)
	if got.PromptTokens != 10 || got.CacheCreationTokens != 4623 || got.CompletionTokens != 18 || got.ReasoningTokens != 9 || got.TotalTokens != 4651 {
		t.Fatalf("expected upstream usage preserved, got %+v", got)
	}

	fallback := resolveAnthropicStreamUsage(nil, 42, 7)
	if fallback.PromptTokens != 42 || fallback.CompletionTokens != 7 || fallback.TotalTokens != 49 {
		t.Fatalf("expected fallback usage, got %+v", fallback)
	}
}

func setupAnthropicMessagesBridgeTestServer(t *testing.T) (*GatewayServer, *storage.MemoryRepository, string, func() map[string]any) {
	t.Helper()
	var mu sync.Mutex
	var lastUpstream map[string]any

	mockUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		lastUpstream = body
		mu.Unlock()

		if stream, _ := body["stream"].(bool); stream {
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			_, _ = fmt.Fprint(w, "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_s1\",\"model\":\"claude-opus-5-5\",\"usage\":{\"input_tokens\":10,\"cache_read_input_tokens\":4096,\"cache_creation_input_tokens\":0,\"output_tokens\":0}}}\n\n")
			_, _ = fmt.Fprint(w, "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"thinking_delta\",\"thinking\":\"thinking step\"}}\n\n")
			_, _ = fmt.Fprint(w, "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"text_delta\",\"text\":\"437\"}}\n\n")
			_, _ = fmt.Fprint(w, "event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":12,\"output_tokens_details\":{\"thinking_tokens\":5}}}\n\n")
			_, _ = fmt.Fprint(w, "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{
			"id":"msg_sync_1",
			"type":"message",
			"role":"assistant",
			"model":"claude-opus-5-5",
			"content":[
				{"type":"thinking","thinking":"19 * 23 = 437"},
				{"type":"text","text":"437"}
			],
			"stop_reason":"end_turn",
			"usage":{
				"input_tokens":10,
				"cache_creation_input_tokens":4623,
				"cache_read_input_tokens":0,
				"output_tokens":30,
				"output_tokens_details":{"thinking_tokens":12}
			}
		}`)
	}))
	t.Cleanup(mockUpstream.Close)

	repo := storage.NewMemoryRepository()
	cfg := defaultTestConfig()
	cfg.Security.Network.OutboundSSRF.AllowPrivateNetworks = true
	cfg.Security.Network.OutboundSSRF.AllowLoopbackHTTP = true
	cfg.Security.Network.OutboundSSRF.AllowInsecureHTTP = true

	gw, err := New(cfg, repo, nil, mockUpstream.Client())
	if err != nil {
		t.Fatalf("New GatewayServer: %v", err)
	}

	ctx := t.Context()
	if err := repo.CreateOrganization(ctx, &domain.Organization{ID: "org-ant-bridge", Name: "AntBridge", Slug: "ant-bridge", IsActive: true}); err != nil {
		t.Fatalf("CreateOrganization: %v", err)
	}
	adminHdr := map[string]string{"Authorization": "Bearer " + cfg.Auth.MasterAdminKey}
	mustAdminPost := func(path string, payload any) []byte {
		raw, _ := json.Marshal(payload)
		req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(raw))
		for k, v := range adminHdr {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		gw.Handler().ServeHTTP(rec, req)
		if rec.Code >= 300 {
			t.Fatalf("POST %s failed (%d): %s", path, rec.Code, rec.Body.String())
		}
		return rec.Body.Bytes()
	}

	var credResp struct{ ID string }
	_ = json.Unmarshal(mustAdminPost("/admin/v1/credentials", map[string]any{
		"org_id": "org-ant-bridge", "provider": "anthropic", "name": "mock-ant",
		"api_key": "sk-ant-synthetic-test", "base_url": mockUpstream.URL,
	}), &credResp)

	if err := repo.UpsertGlobalModel(ctx, &domain.GlobalModel{
		ID:                         "anthropic/claude-opus-5-5",
		Provider:                   domain.ProviderAnthropic,
		ModelName:                  "claude-opus-5-5",
		InputCostMicrosPer1M:       5_000_000,
		CachedInputCostMicrosPer1M: 500_000,
		CacheWriteCostMicrosPer1M:  6_250_000,
		OutputCostMicrosPer1M:      25_000_000,
		PricingStatus:              domain.PricingStatusVerified,
		PricingProvenanceSource:    "test-fixture",
	}); err != nil {
		t.Fatalf("UpsertGlobalModel: %v", err)
	}
	var groupResp struct{ ID string }
	_ = json.Unmarshal(mustAdminPost("/admin/v1/model-groups", map[string]any{
		"org_id": "org-ant-bridge", "alias": "claude-opus-5-5",
	}), &groupResp)
	mustAdminPost("/admin/v1/deployments", map[string]any{
		"model_group_id":  groupResp.ID,
		"global_model_id": "anthropic/claude-opus-5-5",
		"credential_id":   credResp.ID,
		"is_enabled":      true,
	})
	var keyResp struct {
		RawKey string `json:"raw_key"`
	}
	_ = json.Unmarshal(mustAdminPost("/admin/v1/keys", map[string]any{
		"org_id": "org-ant-bridge", "name": "bridge-key",
	}), &keyResp)

	return gw, repo, keyResp.RawKey, func() map[string]any {
		mu.Lock()
		defer mu.Unlock()
		return lastUpstream
	}
}

func TestHandleAnthropicMessages_SyncAndStreamThinkingWithCacheUsage(t *testing.T) {
	t.Parallel()
	gw, _, rawKey, getLastUpstream := setupAnthropicMessagesBridgeTestServer(t)

	// 1. Sync /v1/messages forwards adaptive thinking + output_config + tool_choice and returns thinking + cache_creation_input_tokens.
	syncBody := []byte(`{
		"model":"claude-opus-5-5",
		"max_tokens":512,
		"thinking":{"type":"adaptive"},
		"output_config":{"effort":"high"},
		"tool_choice":{"type":"auto"},
		"messages":[{"role":"user","content":"What is 19 * 23?"}]
	}`)
	syncReq := httptest.NewRequest(http.MethodPost, "/v1/messages", bytes.NewReader(syncBody))
	syncReq.Header.Set("x-api-key", rawKey)
	syncReq.Header.Set("anthropic-version", "2026-10-21")
	syncRec := httptest.NewRecorder()
	gw.Handler().ServeHTTP(syncRec, syncReq)
	if syncRec.Code != http.StatusOK {
		t.Fatalf("sync /v1/messages status=%d body=%s", syncRec.Code, syncRec.Body.String())
	}
	up := getLastUpstream()
	upThinking, _ := up["thinking"].(map[string]any)
	upOutCfg, _ := up["output_config"].(map[string]any)
	if upThinking["type"] != "adaptive" || upThinking["display"] != "summarized" || upOutCfg["effort"] != "high" {
		t.Fatalf("upstream adaptive thinking not forwarded: thinking=%#v output_config=%#v", upThinking, upOutCfg)
	}
	if up["tool_choice"] == nil {
		t.Fatalf("upstream tool_choice dropped: %#v", up)
	}
	var syncOut map[string]any
	if err := json.Unmarshal(syncRec.Body.Bytes(), &syncOut); err != nil {
		t.Fatalf("unmarshal sync response: %v", err)
	}
	content := syncOut["content"].([]any)
	if len(content) != 2 || content[0].(map[string]any)["type"] != "thinking" || content[1].(map[string]any)["type"] != "text" {
		t.Fatalf("expected [thinking, text] blocks, got %#v", content)
	}
	usageOut := syncOut["usage"].(map[string]any)
	if usageOut["input_tokens"] != float64(10) || usageOut["cache_creation_input_tokens"] != float64(4623) {
		t.Fatalf("expected input_tokens=10 and cache_creation_input_tokens=4623, got %#v", usageOut)
	}
	if gotCost := syncRec.Header().Get("X-Gateway-Cost-Micros"); gotCost != "29694" {
		t.Fatalf("expected exact cache-write cost 29694 micro-dollars, got %q", gotCost)
	}

	// 2. Streaming /v1/messages emits thinking_delta -> text_delta SSE blocks and cache_read_input_tokens.
	streamBody := []byte(`{
		"model":"claude-opus-5-5",
		"max_tokens":512,
		"stream":true,
		"thinking":{"type":"adaptive"},
		"output_config":{"effort":"high"},
		"messages":[{"role":"user","content":"What is 19 * 23?"}]
	}`)
	streamReq := httptest.NewRequest(http.MethodPost, "/v1/messages", bytes.NewReader(streamBody))
	streamReq.Header.Set("x-api-key", rawKey)
	streamReq.Header.Set("anthropic-version", "2026-10-21")
	streamRec := httptest.NewRecorder()
	gw.Handler().ServeHTTP(streamRec, streamReq)
	if streamRec.Code != http.StatusOK {
		t.Fatalf("stream /v1/messages status=%d body=%s", streamRec.Code, streamRec.Body.String())
	}
	sseText := streamRec.Body.String()
	for _, want := range []string{
		`"type":"thinking"`,
		`"type":"thinking_delta"`,
		`"thinking":"thinking step"`,
		`"type":"text_delta"`,
		`"text":"437"`,
		`"cache_read_input_tokens":4096`,
		`event: message_stop`,
	} {
		if !strings.Contains(sseText, want) {
			t.Fatalf("streaming /v1/messages missing %q in:\n%s", want, sseText)
		}
	}
}

func TestAnthropicSSEBlockWriter_EmptyStreamCompletion(t *testing.T) {
	t.Parallel()
	rec := httptest.NewRecorder()
	sess := &streamGuardrailSession{}
	bw := &anthropicSSEBlockWriter{
		w:             rec,
		flusher:       rec,
		streamSession: sess,
		reqID:         "req-empty",
		model:         "claude-opus-5-5",
		estTokens:     12,
	}
	if err := bw.startMessage(); err != nil {
		t.Fatalf("startMessage: %v", err)
	}
	bw.finishStream(domain.TokenUsage{PromptTokens: 12, CompletionTokens: 0})
	body := rec.Body.String()
	for _, want := range []string{
		`event: message_start`,
		`event: content_block_start`,
		`"type":"text"`,
		`event: content_block_stop`,
		`event: message_delta`,
		`event: message_stop`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("empty stream missing %q in:\n%s", want, body)
		}
	}
}

func TestHandleAnthropicMessages_CrossProviderOpenAIBridgeParity(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	var captured []map[string]any

	mockOpenAI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		captured = append(captured, body)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{
			"id":"chatcmpl-oai-bridge-1",
			"object":"chat.completion",
			"created":1730000000,
			"model":"gpt-4o-mini",
			"choices":[{"index":0,"message":{"role":"assistant","content":"Bridge OK"},"finish_reason":"stop"}],
			"usage":{"prompt_tokens":14,"completion_tokens":4,"total_tokens":18}
		}`)
	}))
	defer mockOpenAI.Close()

	repo := storage.NewMemoryRepository()
	cfg := defaultTestConfig()
	cfg.Security.Network.OutboundSSRF.AllowPrivateNetworks = true
	cfg.Security.Network.OutboundSSRF.AllowLoopbackHTTP = true
	cfg.Security.Network.OutboundSSRF.AllowInsecureHTTP = true

	gw, err := New(cfg, repo, nil, mockOpenAI.Client())
	if err != nil {
		t.Fatalf("New GatewayServer: %v", err)
	}
	ctx := t.Context()
	if err := repo.CreateOrganization(ctx, &domain.Organization{ID: "org-oai-bridge", Name: "OAIBridge", Slug: "oai-bridge", IsActive: true}); err != nil {
		t.Fatalf("CreateOrganization: %v", err)
	}
	mustAdmin := func(path string, payload any) []byte {
		raw, _ := json.Marshal(payload)
		req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(raw))
		req.Header.Set("Authorization", "Bearer "+cfg.Auth.MasterAdminKey)
		rec := httptest.NewRecorder()
		gw.Handler().ServeHTTP(rec, req)
		if rec.Code >= 300 {
			t.Fatalf("POST %s failed (%d): %s", path, rec.Code, rec.Body.String())
		}
		return rec.Body.Bytes()
	}

	var cred struct{ ID string }
	_ = json.Unmarshal(mustAdmin("/admin/v1/credentials", map[string]any{
		"org_id": "org-oai-bridge", "provider": "openai", "name": "mock-oai",
		"api_key": "sk-oai-synthetic-test", "base_url": mockOpenAI.URL,
	}), &cred)
	if err := repo.UpsertGlobalModel(ctx, &domain.GlobalModel{
		ID: "openai/gpt-4o-mini", Provider: domain.ProviderOpenAI, ModelName: "gpt-4o-mini",
		InputCostMicrosPer1M: 150_000, OutputCostMicrosPer1M: 600_000,
		PricingStatus: domain.PricingStatusVerified, PricingProvenanceSource: "test-fixture",
	}); err != nil {
		t.Fatalf("UpsertGlobalModel: %v", err)
	}
	var grp struct{ ID string }
	_ = json.Unmarshal(mustAdmin("/admin/v1/model-groups", map[string]any{
		"org_id": "org-oai-bridge", "alias": "gpt-4o-mini",
	}), &grp)
	mustAdmin("/admin/v1/deployments", map[string]any{
		"model_group_id": grp.ID, "global_model_id": "openai/gpt-4o-mini", "credential_id": cred.ID,
	})
	var keyResp struct {
		RawKey string `json:"raw_key"`
	}
	_ = json.Unmarshal(mustAdmin("/admin/v1/keys", map[string]any{
		"org_id": "org-oai-bridge", "name": "oai-bridge-key",
	}), &keyResp)

	send := func(toolChoice map[string]any) map[string]any {
		raw, _ := json.Marshal(map[string]any{
			"model":       "gpt-4o-mini",
			"max_tokens":  64,
			"tools":       []map[string]any{{"name": "get_weather", "description": "weather", "input_schema": map[string]any{"type": "object"}}},
			"tool_choice": toolChoice,
			"messages":    []map[string]any{{"role": "user", "content": "hi"}},
		})
		req := httptest.NewRequest(http.MethodPost, "/v1/messages", bytes.NewReader(raw))
		req.Header.Set("x-api-key", keyResp.RawKey)
		rec := httptest.NewRecorder()
		gw.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("/v1/messages -> openai status=%d body=%s", rec.Code, rec.Body.String())
		}
		var out map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("unmarshal response: %v", err)
		}
		return out
	}

	respAuto := send(map[string]any{"type": "auto"})
	respTool := send(map[string]any{"type": "tool", "name": "get_weather"})

	mu.Lock()
	defer mu.Unlock()
	if len(captured) != 2 {
		t.Fatalf("expected 2 upstream OpenAI requests, got %d", len(captured))
	}
	if captured[0]["tool_choice"] != "auto" {
		t.Fatalf("expected canonical OpenAI tool_choice=\"auto\", got %#v", captured[0]["tool_choice"])
	}
	tcObj, _ := captured[1]["tool_choice"].(map[string]any)
	fnObj, _ := tcObj["function"].(map[string]any)
	if tcObj["type"] != "function" || fnObj["name"] != "get_weather" {
		t.Fatalf("expected canonical OpenAI function tool_choice, got %#v", captured[1]["tool_choice"])
	}
	for _, resp := range []map[string]any{respAuto, respTool} {
		usage := resp["usage"].(map[string]any)
		if usage["input_tokens"] != float64(14) || usage["output_tokens"] != float64(4) {
			t.Fatalf("unexpected non-cached usage: %#v", usage)
		}
		if _, hasCC := usage["cache_creation_input_tokens"]; hasCC {
			t.Fatalf("unexpected cache_creation_input_tokens for non-cached OpenAI response: %#v", usage)
		}
		if _, hasCR := usage["cache_read_input_tokens"]; hasCR {
			t.Fatalf("unexpected cache_read_input_tokens for non-cached OpenAI response: %#v", usage)
		}
	}
}
