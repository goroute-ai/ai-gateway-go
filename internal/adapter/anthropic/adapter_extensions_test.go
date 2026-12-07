package anthropic_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/goroute-ai/ai-gateway-go/internal/adapter/anthropic"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/finops"
	"github.com/goroute-ai/ai-gateway-go/internal/security/network"
)

func loopbackTestPolicy(t *testing.T) *network.Policy {
	t.Helper()
	pol, err := network.NewPolicy(network.OutboundSSRFConfig{
		AllowPrivateNetworks: true,
		AllowInsecureHTTP:    true,
	})
	if err != nil {
		t.Fatalf("network.NewPolicy: %v", err)
	}
	return pol
}

func TestAnthropic_Extensions_PayloadAndCacheAccounting(t *testing.T) {
	var captured map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &captured)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"id": "msg_1",
			"type": "message",
			"role": "assistant",
			"model": "claude-sonnet-4-6",
			"content": [
				{"type": "tool_use", "id": "tu_1", "name": "weather_get_forecast", "input": {"city": "NYC"}}
			],
			"stop_reason": "tool_use",
			"usage": {
				"input_tokens": 100,
				"output_tokens": 20,
				"cache_read_input_tokens": 60,
				"cache_creation_input_tokens": 30
			}
		}`))
	}))
	defer srv.Close()

	adp := anthropic.NewAdapter(srv.Client())
	adp.SetSSRFPolicy(loopbackTestPolicy(t))
	dep := &domain.Deployment{
		ID: "dep-ant-ext",
		GlobalModel: &domain.GlobalModel{
			ID:        "anthropic/claude-sonnet-4-6",
			Provider:  domain.ProviderAnthropic,
			ModelName: "claude-sonnet-4-6",
		},
		Credential: &domain.ProviderCredential{
			BaseURL:         srv.URL,
			DecryptedAPIKey: "sk-ant-test",
		},
	}

	imgB64 := base64.StdEncoding.EncodeToString([]byte("img"))
	docB64 := base64.StdEncoding.EncodeToString([]byte("%PDF"))
	req := &domain.CanonicalChatRequest{
		Model:           "claude-sonnet-4-6",
		ReasoningEffort: "high",
		ToolChoice: map[string]any{
			"type":     "function",
			"function": map[string]any{"name": "weather.get/forecast"},
		},
		Tools: []domain.CanonicalTool{
			{
				Type:         "function",
				CacheControl: &domain.CacheControl{Type: "ephemeral"},
				Function: domain.CanonicalFunction{
					Name:        "weather.get/forecast",
					Description: "Get weather",
					Parameters:  map[string]any{"type": "object"},
				},
			},
		},
		ResponseFormat: &domain.ResponseFormat{
			Type: "json_schema",
			JSONSchema: map[string]any{
				"schema": map[string]any{"type": "object", "properties": map[string]any{"ok": map[string]any{"type": "boolean"}}},
			},
		},
		Messages: []domain.CanonicalMessage{
			{Role: "system", Content: "Be concise.", CacheControl: &domain.CacheControl{Type: "ephemeral"}},
			{
				Role: "user",
				Parts: []domain.ContentPart{
					{Type: "text", Text: "Look"},
					{Type: "image_url", ImageURL: &domain.ImageURL{URL: "data:image/png;base64," + imgB64}},
					{Type: "document", Document: &domain.DocumentPart{MimeType: "application/pdf", Data: docB64}},
				},
			},
		},
	}

	resp, err := adp.ChatCompletion(context.Background(), dep, req)
	if err != nil {
		t.Fatalf("ChatCompletion failed: %v", err)
	}

	// PromptTokens must equal InputTokens + CacheReadInputTokens (100 + 60 = 160)
	if resp.Usage.PromptTokens != 160 {
		t.Fatalf("expected PromptTokens=160, got %d", resp.Usage.PromptTokens)
	}
	if resp.Usage.CachedPromptTokens != 60 || resp.Usage.CacheCreationTokens != 30 {
		t.Fatalf("expected cached=60 cache_creation=30, got %d / %d", resp.Usage.CachedPromptTokens, resp.Usage.CacheCreationTokens)
	}
	// Tool name reverse-mapped from weather_get_forecast -> weather.get/forecast
	if len(resp.Choices[0].Message.ToolCalls) != 1 || resp.Choices[0].Message.ToolCalls[0].Function.Name != "weather.get/forecast" {
		t.Fatalf("expected reverse-mapped tool name weather.get/forecast, got %#v", resp.Choices[0].Message.ToolCalls)
	}

	// Adaptive thinking for Claude 4.6
	thinking, ok := captured["thinking"].(map[string]any)
	if !ok || thinking["type"] != "adaptive" {
		t.Fatalf("expected adaptive thinking for 4.6 model, got %#v", captured["thinking"])
	}
	outCfg, ok := captured["output_config"].(map[string]any)
	if !ok || outCfg["effort"] != "high" {
		t.Fatalf("expected output_config.effort=high, got %#v", captured["output_config"])
	}
	if _, ok := captured["output_format"].(map[string]any); !ok {
		t.Fatalf("expected output_format in payload, got %#v", captured["output_format"])
	}
	// System array with cache_control
	sysArr, ok := captured["system"].([]any)
	if !ok || len(sysArr) != 1 {
		t.Fatalf("expected system array with cache_control, got %#v", captured["system"])
	}
	// Tool choice sanitized
	tc := captured["tool_choice"].(map[string]any)
	if tc["type"] != "tool" || tc["name"] != "weather_get_forecast" {
		t.Fatalf("expected sanitized tool_choice, got %#v", tc)
	}
}

func TestAnthropic_ReasoningPreservesExplicitMaxTokens(t *testing.T) {
	var captured map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&captured)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"msg_1","type":"message","role":"assistant","model":"claude-3-7-sonnet","content":[{"type":"text","text":"ok"}],"stop_reason":"end_turn","usage":{"input_tokens":1,"output_tokens":1}}`))
	}))
	defer srv.Close()

	adp := anthropic.NewAdapter(srv.Client())
	adp.SetSSRFPolicy(loopbackTestPolicy(t))
	maxTokens := 1500
	_, err := adp.ChatCompletion(context.Background(), &domain.Deployment{
		GlobalModel: &domain.GlobalModel{Provider: domain.ProviderAnthropic, ModelName: "claude-3-7-sonnet"},
		Credential:  &domain.ProviderCredential{BaseURL: srv.URL, DecryptedAPIKey: "sk-ant-test"},
	}, &domain.CanonicalChatRequest{
		Model: "claude-3-7-sonnet", MaxTokens: &maxTokens, ReasoningEffort: "high",
		Messages: []domain.CanonicalMessage{{Role: "user", Content: "solve"}},
	})
	if err != nil {
		t.Fatalf("ChatCompletion: %v", err)
	}
	if captured["max_tokens"] != float64(maxTokens) {
		t.Fatalf("max_tokens = %v, want explicit limit %d", captured["max_tokens"], maxTokens)
	}
	thinking := captured["thinking"].(map[string]any)
	if thinking["budget_tokens"] != float64(maxTokens-1) {
		t.Fatalf("thinking budget = %v, want %d below max_tokens", thinking["budget_tokens"], maxTokens-1)
	}
}

func TestAnthropic_ReasoningRejectsImpossibleExplicitMaxTokens(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { calls++ }))
	defer srv.Close()

	adp := anthropic.NewAdapter(srv.Client())
	adp.SetSSRFPolicy(loopbackTestPolicy(t))
	maxTokens := 1024
	_, err := adp.ChatCompletion(context.Background(), &domain.Deployment{
		GlobalModel: &domain.GlobalModel{Provider: domain.ProviderAnthropic, ModelName: "claude-3-7-sonnet"},
		Credential:  &domain.ProviderCredential{BaseURL: srv.URL, DecryptedAPIKey: "sk-ant-test"},
	}, &domain.CanonicalChatRequest{
		Model: "claude-3-7-sonnet", MaxTokens: &maxTokens, ReasoningEffort: "high",
		Messages: []domain.CanonicalMessage{{Role: "user", Content: "solve"}},
	})
	if err == nil || calls != 0 {
		t.Fatalf("expected invalid request before dispatch, err=%v calls=%d", err, calls)
	}
}

func TestAnthropic_LegacyThinkingBudgetAndStreamReverseMap(t *testing.T) {
	var captured map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &captured)
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte("event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"m1\",\"model\":\"claude-3-7-sonnet\",\"usage\":{\"input_tokens\":80,\"cache_read_input_tokens\":20,\"cache_creation_input_tokens\":10}}}\n\n"))
		_, _ = w.Write([]byte("event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"tu_2\",\"name\":\"a_b_c\"}}\n\n"))
		_, _ = w.Write([]byte("event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{}\"}}\n\n"))
		_, _ = w.Write([]byte("event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"tool_use\"},\"usage\":{\"output_tokens\":12}}\n\n"))
	}))
	defer srv.Close()

	adp := anthropic.NewAdapter(srv.Client())
	adp.SetSSRFPolicy(loopbackTestPolicy(t))
	dep := &domain.Deployment{
		ID: "dep-ant-legacy",
		GlobalModel: &domain.GlobalModel{
			ID:        "anthropic/claude-3-7-sonnet",
			Provider:  domain.ProviderAnthropic,
			ModelName: "claude-3-7-sonnet",
		},
		Credential: &domain.ProviderCredential{
			BaseURL:         srv.URL,
			DecryptedAPIKey: "sk-ant-test",
		},
	}
	req := &domain.CanonicalChatRequest{
		Model:           "claude-3-7-sonnet",
		ReasoningEffort: "medium",
		Tools: []domain.CanonicalTool{
			{Type: "function", Function: domain.CanonicalFunction{Name: "a.b:c", Parameters: map[string]any{"type": "object"}}},
		},
		Messages: []domain.CanonicalMessage{{Role: "user", Content: "hi"}},
	}

	var toolName string
	usage, err := adp.StreamChatCompletion(context.Background(), dep, req, func(chunk *domain.CanonicalStreamChunk) error {
		for _, c := range chunk.Choices {
			for _, tc := range c.Delta.ToolCalls {
				if tc.Function.Name != "" {
					toolName = tc.Function.Name
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("StreamChatCompletion failed: %v", err)
	}
	if toolName != "a.b:c" {
		t.Fatalf("expected reverse-mapped stream tool name a.b:c, got %q", toolName)
	}
	if usage.PromptTokens != 100 || usage.CachedPromptTokens != 20 || usage.CacheCreationTokens != 10 {
		t.Fatalf("unexpected stream usage: %+v", usage)
	}
	thinking := captured["thinking"].(map[string]any)
	if thinking["type"] != "enabled" || thinking["budget_tokens"] != float64(4096) {
		t.Fatalf("expected enabled thinking with budget_tokens=4096, got %#v", thinking)
	}
}

func TestAnthropic_DisabledReasoningEffortOmitsThinkingAndPreservesTemperature(t *testing.T) {
	var captured map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&captured)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"msg_none","type":"message","role":"assistant","model":"claude-haiku-4-5-20251001","content":[{"type":"text","text":"ok"}],"stop_reason":"end_turn","usage":{"input_tokens":5,"output_tokens":2}}`))
	}))
	defer srv.Close()

	adp := anthropic.NewAdapter(srv.Client())
	adp.SetSSRFPolicy(loopbackTestPolicy(t))
	temp := 0.3
	maxTok := 128
	dep := &domain.Deployment{
		ID:          "dep-ant-none",
		GlobalModel: &domain.GlobalModel{ID: "anthropic/claude-haiku-4-5-20251001", Provider: domain.ProviderAnthropic, ModelName: "claude-haiku-4-5-20251001"},
		Credential:  &domain.ProviderCredential{BaseURL: srv.URL, DecryptedAPIKey: "sk-ant-test"},
	}

	for _, effort := range []string{"none", "off"} {
		captured = nil
		_, err := adp.ChatCompletion(context.Background(), dep, &domain.CanonicalChatRequest{
			Model:           "claude-haiku-4-5-20251001",
			MaxTokens:       &maxTok,
			Temperature:     &temp,
			ReasoningEffort: effort,
			Messages:        []domain.CanonicalMessage{{Role: "user", Content: "hi"}},
		})
		if err != nil {
			t.Fatalf("effort=%q failed unexpectedly with small max_tokens: %v", effort, err)
		}
		if _, hasThinking := captured["thinking"]; hasThinking {
			t.Fatalf("effort=%q must not emit thinking block: %+v", effort, captured)
		}
		if gotTemp, ok := captured["temperature"].(float64); !ok || gotTemp != 0.3 {
			t.Fatalf("effort=%q must preserve temperature=0.3, got %v", effort, captured["temperature"])
		}
	}
}

func TestAnthropic_Claude55AdaptiveThinkingDisplayAndCacheWriteUsage(t *testing.T) {
	t.Parallel()
	var captured map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&captured)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"id":"msg_opus55",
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
		}`))
	}))
	defer srv.Close()

	adp := anthropic.NewAdapter(srv.Client())
	adp.SetSSRFPolicy(loopbackTestPolicy(t))
	gm := &domain.GlobalModel{
		ID:                         "anthropic/claude-opus-5-5",
		Provider:                   domain.ProviderAnthropic,
		ModelName:                  "claude-opus-5-5",
		InputCostMicrosPer1M:       5_000_000,
		CachedInputCostMicrosPer1M: 500_000,
		CacheWriteCostMicrosPer1M:  6_250_000,
		OutputCostMicrosPer1M:      25_000_000,
	}
	dep := &domain.Deployment{
		ID:          "dep-opus55",
		GlobalModel: gm,
		Credential:  &domain.ProviderCredential{BaseURL: srv.URL, DecryptedAPIKey: "sk-ant-test"},
	}

	resp, err := adp.ChatCompletion(t.Context(), dep, &domain.CanonicalChatRequest{
		Model:           "claude-opus-5-5",
		ReasoningEffort: "high",
		Messages:        []domain.CanonicalMessage{{Role: "user", Content: "What is 19 * 23?"}},
	})
	if err != nil {
		t.Fatalf("ChatCompletion failed: %v", err)
	}
	thinking, _ := captured["thinking"].(map[string]any)
	if thinking["type"] != "adaptive" || thinking["display"] != "summarized" {
		t.Fatalf("expected adaptive summarized thinking, got %#v", thinking)
	}
	outCfg, _ := captured["output_config"].(map[string]any)
	if outCfg["effort"] != "high" {
		t.Fatalf("expected output_config.effort=high, got %#v", outCfg)
	}
	if resp.Choices[0].Message.ReasoningContent != "19 * 23 = 437" {
		t.Fatalf("unexpected reasoning content: %q", resp.Choices[0].Message.ReasoningContent)
	}
	if resp.Usage.PromptTokens != 10 || resp.Usage.CacheCreationTokens != 4623 || resp.Usage.ReasoningTokens != 12 || resp.Usage.TotalTokens != 4663 {
		t.Fatalf("unexpected usage (cache write must not be clamped): %+v", resp.Usage)
	}
	// Exact integer micro-dollar billing:
	// 10*5_000_000 + 4623*6_250_000 + 30*25_000_000 = 50_000_000 + 28_893_750_000 + 750_000_000 = 29_693_750_000 -> ceil = 29694 micro-dollars.
	if cost := finops.CalculateCostMicros(gm, resp.Usage); cost != 29694 {
		t.Fatalf("CalculateCostMicros = %d, want 29694", cost)
	}
}

func TestAnthropic_ModelThinkingModeClassificationAndToolChoiceSanitization(t *testing.T) {
	t.Parallel()
	tests := []struct {
		model        string
		wantAdaptive bool
	}{
		{model: "claude-3-5-sonnet", wantAdaptive: false},
		{model: "claude-3.5-haiku", wantAdaptive: false},
		{model: "claude-3-7-sonnet", wantAdaptive: false},
		{model: "claude-haiku-4-5-20251001", wantAdaptive: false},
		{model: "claude-sonnet-4-5", wantAdaptive: false},
		{model: "claude-sonnet-4.5", wantAdaptive: false},
		{model: "claude-sonnet-4-6", wantAdaptive: true},
		{model: "claude-opus-4-6", wantAdaptive: true},
		{model: "claude-opus-4-8", wantAdaptive: true},
		{model: "claude-opus-5", wantAdaptive: true},
		{model: "claude-opus-5-5", wantAdaptive: true},
		{model: "claude-sonnet-5.5", wantAdaptive: true},
		{model: "claude-haiku-5-5", wantAdaptive: true},
	}

	for _, tc := range tests {
		t.Run(tc.model, func(t *testing.T) {
			t.Parallel()
			var captured map[string]any
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_ = json.NewDecoder(r.Body).Decode(&captured)
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"id":"msg_mode","type":"message","role":"assistant","model":"` + tc.model + `","content":[{"type":"text","text":"ok"}],"stop_reason":"end_turn","usage":{"input_tokens":5,"output_tokens":2}}`))
			}))
			defer srv.Close()

			adp := anthropic.NewAdapter(srv.Client())
			adp.SetSSRFPolicy(loopbackTestPolicy(t))
			dep := &domain.Deployment{
				ID:          "dep-" + tc.model,
				GlobalModel: &domain.GlobalModel{ID: "anthropic/" + tc.model, Provider: domain.ProviderAnthropic, ModelName: tc.model},
				Credential:  &domain.ProviderCredential{BaseURL: srv.URL, DecryptedAPIKey: "sk-ant-test"},
			}
			maxTok := 2048
			_, err := adp.ChatCompletion(t.Context(), dep, &domain.CanonicalChatRequest{
				Model:           tc.model,
				MaxTokens:       &maxTok,
				ReasoningEffort: "minimal",
				Tools: []domain.CanonicalTool{{
					Type:     "function",
					Function: domain.CanonicalFunction{Name: "weather.get/forecast"},
				}},
				ToolChoice: map[string]any{"type": "tool", "name": "weather.get/forecast", "disable_parallel_tool_use": true},
				Messages:   []domain.CanonicalMessage{{Role: "user", Content: "hi"}},
			})
			if err != nil {
				t.Fatalf("ChatCompletion(%s) failed: %v", tc.model, err)
			}
			thinking, _ := captured["thinking"].(map[string]any)
			if tc.wantAdaptive {
				if thinking["type"] != "adaptive" || thinking["display"] != "summarized" {
					t.Fatalf("%s: expected adaptive summarized thinking, got %#v", tc.model, thinking)
				}
			} else {
				if thinking["type"] != "enabled" || thinking["budget_tokens"] != float64(1024) {
					t.Fatalf("%s: expected fixed-budget enabled thinking (1024), got %#v", tc.model, thinking)
				}
			}
			tcOut, _ := captured["tool_choice"].(map[string]any)
			if tcOut["type"] != "tool" || tcOut["name"] != "weather_get_forecast" || tcOut["disable_parallel_tool_use"] != true {
				t.Fatalf("%s: expected sanitized tool_choice preserving disable_parallel_tool_use, got %#v", tc.model, tcOut)
			}
		})
	}
}
