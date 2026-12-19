package client_test

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/coder/websocket"
	"github.com/goroute-ai/ai-gateway-go/pkg/gateway/client"
)

func newMockGatewayServer(t *testing.T, capturedAuth *string, capturedBody *map[string]any) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*capturedAuth = r.Header.Get("Authorization")
		switch r.URL.Path {
		case "/v1/chat/completions":
			if err := json.NewDecoder(r.Body).Decode(capturedBody); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("X-Gateway-Provider", "openai")
			w.Header().Set("X-Gateway-Model", "gpt-4.1")
			w.Header().Set("X-Gateway-Request-Id", "req-thin-1")
			w.Header().Set("X-Gateway-Cost-Micros", "4200")
			w.Header().Set("X-Gateway-Fallback-Attempted", "true")
			w.Header().Set("X-Gateway-Dropped-Params", "top_k, seed")
			_, _ = w.Write([]byte(`{
				"id": "chatcmpl_1",
				"object": "chat.completion",
				"model": "gpt-4.1",
				"choices": [{"index": 0, "message": {"role": "assistant", "content": "hello remote"}, "finish_reason": "stop"}],
				"usage": {"prompt_tokens": 5, "completion_tokens": 2, "total_tokens": 7}
			}`))
		case "/v1/models":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"data":[{"id":"gpt-4.1"},{"id":"claude-sonnet-4"}]}`))
		case "/v1/tokenize":
			http.Error(w, `{"error":{"message":"rate limited"}}`, http.StatusTooManyRequests)
		case "/admin/v1/config":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"big":"` + strings.Repeat("x", 1024) + `"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestClient_HTTPChatAndTelemetryHeaders(t *testing.T) {
	t.Parallel()

	var capturedAuth string
	var capturedBody map[string]any
	srv := newMockGatewayServer(t, &capturedAuth, &capturedBody)

	c := client.New(srv.URL, "sk-gw-thin-key", client.WithHTTPClient(srv.Client()))
	res, err := c.Chat(t.Context(), "gpt-4.1", "hi", client.WithSystem("be brief"), client.WithMaxTokens(32))
	if err != nil {
		t.Fatalf("Chat: %v", err)
	}
	if capturedAuth != "Bearer sk-gw-thin-key" {
		t.Fatalf("Authorization = %q, want Bearer sk-gw-thin-key", capturedAuth)
	}
	if res.Content != "hello remote" || res.Provider != "openai" || res.CostMicros != 4200 || !res.FallbackAttempted || len(res.DroppedParams) != 2 {
		t.Fatalf("unexpected ChatResult: %+v", res)
	}
	if res.WinningDeployment != "openai/gpt-4.1" {
		t.Fatalf("WinningDeployment = %q, want openai/gpt-4.1", res.WinningDeployment)
	}
}

func TestClient_AuthScopingErrorsAndBounds(t *testing.T) {
	t.Parallel()

	var capturedAuth string
	var capturedBody map[string]any
	srv := newMockGatewayServer(t, &capturedAuth, &capturedBody)

	c := client.New(srv.URL, "sk-gw-thin-key", client.WithHTTPClient(srv.Client()))
	scoped := c.WithKey("sk-gw-scoped")
	if scoped.AdminKey() != "" || scoped.APIKey() != "sk-gw-scoped" {
		t.Fatalf("expected scoped client to clear AdminKey, got api=%q admin=%q", scoped.APIKey(), scoped.AdminKey())
	}
	models, err := scoped.ListModels(t.Context())
	if err != nil || len(models) != 2 {
		t.Fatalf("ListModels: models=%v err=%v", models, err)
	}
	if capturedAuth != "Bearer sk-gw-scoped" {
		t.Fatalf("expected scoped bearer header, got %q", capturedAuth)
	}

	if _, err := c.Tokenize(t.Context(), client.TokenizeRequest{Model: "gpt-4.1", Prompt: "abc"}); err == nil || !strings.Contains(err.Error(), "HTTP 429") {
		t.Fatalf("expected HTTP 429 error, got %v", err)
	}

	tiny := client.New(srv.URL, "sk-gw-thin-key", client.WithMaxResponseBytes(64))
	if _, err := tiny.GetConfig(t.Context()); !errors.Is(err, client.ErrResponseTooLarge) {
		t.Fatalf("expected ErrResponseTooLarge, got %v", err)
	}
}

func TestClient_SSEStreamingAndMCP(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/chat/completions":
			w.Header().Set("Content-Type", "text/event-stream")
			w.Header().Set("X-Gateway-Provider", "anthropic")
			_, _ = w.Write([]byte("data: {\"model\":\"claude-sonnet-4\",\"choices\":[{\"delta\":{\"content\":\"hel\"}}]}\n\n"))
			_, _ = w.Write([]byte("data: {\"model\":\"claude-sonnet-4\",\"choices\":[{\"delta\":{\"content\":\"lo\"}}],\"usage\":{\"total_tokens\":9}}\n\n"))
			_, _ = w.Write([]byte("data: [DONE]\n\n"))
		case "/v1/responses":
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = w.Write([]byte("data: {\"type\":\"response.output_text.delta\",\"delta\":\"streamed\"}\n\n"))
			_, _ = w.Write([]byte("data: [DONE]\n\n"))
		case "/mcp/docs":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"search"}]}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	c := client.New(srv.URL, "sk-gw-stream")
	var deltas []string
	chatRes, err := c.StreamChat(t.Context(), "claude-sonnet-4", "say hi", func(delta string) error {
		deltas = append(deltas, delta)
		return nil
	})
	if err != nil {
		t.Fatalf("StreamChat: %v", err)
	}
	if chatRes.Content != "hello" || len(deltas) != 2 || chatRes.Usage.TotalTokens != 9 || chatRes.Provider != "anthropic" {
		t.Fatalf("unexpected StreamChat result: %+v deltas=%v", chatRes, deltas)
	}

	var respDeltas []string
	respOut, err := c.StreamResponse(t.Context(), client.ResponseRequest{Model: "gpt-4.1", Input: "hi"}, func(delta string) error {
		respDeltas = append(respDeltas, delta)
		return nil
	})
	if err != nil {
		t.Fatalf("StreamResponse: %v", err)
	}
	if len(respDeltas) != 1 || respDeltas[0] != "streamed" || len(respOut.Output) != 1 {
		t.Fatalf("unexpected StreamResponse result: %+v deltas=%v", respOut, respDeltas)
	}

	tools, err := c.ListMCPTools(t.Context(), "docs")
	if err != nil || len(tools) != 1 || tools[0]["name"] != "search" {
		t.Fatalf("ListMCPTools: tools=%v err=%v", tools, err)
	}
}

func TestClient_RealtimeWebSocket(t *testing.T) {
	t.Parallel()

	var capturedRegion string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedRegion = r.Header.Get("X-Gateway-Allowed-Region")
		conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{"realtime"}})
		if err != nil {
			return
		}
		defer func() { _ = conn.Close(websocket.StatusNormalClosure, "done") }()

		msgType, data, err := conn.Read(r.Context())
		if err != nil {
			return
		}
		_ = conn.Write(r.Context(), msgType, data)
	}))
	defer srv.Close()

	c := client.New(srv.URL, "sk-gw-rt")
	sess, err := c.ConnectRealtimeWithHints(t.Context(), "gpt-4o-realtime", &client.RoutingHints{AllowedRegion: "us-east-1"})
	if err != nil {
		t.Fatalf("ConnectRealtimeWithHints: %v", err)
	}
	defer func() { _ = sess.Close() }()

	if capturedRegion != "us-east-1" {
		t.Fatalf("X-Gateway-Allowed-Region = %q, want us-east-1", capturedRegion)
	}
	if err := sess.SendEvent(t.Context(), client.RealtimeEvent{Type: "session.update", EventID: "evt-1"}); err != nil {
		t.Fatalf("SendEvent: %v", err)
	}
	ev, err := sess.ReadEvent(t.Context())
	if err != nil || ev.Type != "session.update" || ev.EventID != "evt-1" {
		t.Fatalf("ReadEvent: ev=%+v err=%v", ev, err)
	}
}

func TestClient_StreamChatWithMessages_ToolsReasoningAndCostTrailer(t *testing.T) {
	t.Parallel()

	var capturedBody map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" {
			http.NotFound(w, r)
			return
		}
		if err := json.NewDecoder(r.Body).Decode(&capturedBody); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Add("Trailer", "X-Gateway-Cost-Micros")
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("X-Gateway-Provider", "gemini")
		w.Header().Set("X-Gateway-Model", "gemini-3.5-flash-lite")
		w.Header().Set("X-Gateway-Request-Id", "req-stream-tools-1")
		w.Header().Set("X-Gateway-Pricing-Status", "verified")
		flusher, _ := w.(http.Flusher)

		_, _ = w.Write([]byte("data: {\"id\":\"chatcmpl-s1\",\"object\":\"chat.completion.chunk\",\"created\":1700000000,\"model\":\"gemini-3.5-flash-lite\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"reasoning_content\":\"thinking \"}}]}\n\n"))
		_, _ = w.Write([]byte("data: {\"id\":\"chatcmpl-s1\",\"object\":\"chat.completion.chunk\",\"created\":1700000000,\"model\":\"gemini-3.5-flash-lite\",\"choices\":[{\"index\":0,\"delta\":{\"reasoning_content\":\"hard\",\"content\":\"Checking \"}}]}\n\n"))
		_, _ = w.Write([]byte("data: {\"id\":\"chatcmpl-s1\",\"object\":\"chat.completion.chunk\",\"created\":1700000000,\"model\":\"gemini-3.5-flash-lite\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"weather.\",\"tool_calls\":[{\"index\":0,\"id\":\"call_1\",\"type\":\"function\",\"function\":{\"name\":\"get_weather\",\"arguments\":\"{\\\"city\\\":\"},\"extra_content\":{\"google\":{\"thought_signature\":\"sig_abc\"}}}]}}]}\n\n"))
		_, _ = w.Write([]byte("data: {\"id\":\"chatcmpl-s1\",\"object\":\"chat.completion.chunk\",\"created\":1700000000,\"model\":\"gemini-3.5-flash-lite\",\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\"\\\"Tokyo\\\"}\"}}]},\"finish_reason\":\"tool_calls\"}],\"usage\":{\"prompt_tokens\":12,\"completion_tokens\":8,\"total_tokens\":20,\"reasoning_tokens\":3}}\n\n"))
		_, _ = w.Write([]byte("data: [DONE]\n\n"))
		if flusher != nil {
			flusher.Flush()
		}
		w.Header().Set("X-Gateway-Cost-Micros", "1234")
	}))
	defer srv.Close()

	c := client.New(srv.URL, "test-client-stream-key", client.WithHTTPClient(srv.Client()))
	var deltas []string
	res, err := c.StreamChatWithMessages(
		t.Context(),
		client.ChatRequest{
			Model: "gemini/gemini-3.5-flash-lite",
			Messages: []client.Message{
				{Role: "user", Content: "Hi"},
				{Role: "assistant", Content: "Hello!"},
				{Role: "user", Content: "Weather in Tokyo?"},
			},
			Tools: []client.Tool{
				{Type: "function", Function: client.ToolFunction{Name: "get_weather", Parameters: map[string]any{"type": "object"}}},
			},
		},
		func(delta string) error {
			deltas = append(deltas, delta)
			return nil
		},
		client.WithSystem("Be concise."),
	)
	if err != nil {
		t.Fatalf("StreamChatWithMessages: %v", err)
	}

	if streamVal, _ := capturedBody["stream"].(bool); !streamVal {
		t.Fatalf("expected stream=true in request, got %+v", capturedBody["stream"])
	}
	msgs, _ := capturedBody["messages"].([]any)
	if len(msgs) != 4 {
		t.Fatalf("expected 4 messages (system + 3 turns), got %d", len(msgs))
	}
	if first, _ := msgs[0].(map[string]any); first["role"] != "system" {
		t.Fatalf("expected first message role=system, got %+v", first)
	}
	if tools, _ := capturedBody["tools"].([]any); len(tools) != 1 {
		t.Fatalf("expected 1 tool in request, got %+v", capturedBody["tools"])
	}

	if res.Content != "Checking weather." || strings.Join(deltas, "") != "Checking weather." {
		t.Fatalf("content=%q deltas=%v", res.Content, deltas)
	}
	if res.ReasoningContent != "thinking hard" {
		t.Fatalf("ReasoningContent = %q, want %q", res.ReasoningContent, "thinking hard")
	}
	if res.FinishReason != "tool_calls" || len(res.Raw.Choices) != 1 || res.Raw.Choices[0].FinishReason != "tool_calls" {
		t.Fatalf("FinishReason=%q raw=%+v", res.FinishReason, res.Raw.Choices)
	}
	if res.CostMicros != 1234 {
		t.Fatalf("CostMicros = %d, want 1234 from HTTP trailer", res.CostMicros)
	}
	if res.Usage.TotalTokens != 20 || res.Usage.ReasoningTokens != 3 {
		t.Fatalf("unexpected usage: %+v", res.Usage)
	}
	if len(res.ToolCalls) != 1 || len(res.Raw.Choices[0].Message.ToolCalls) != 1 {
		t.Fatalf("expected 1 aggregated tool call, got top=%+v raw=%+v", res.ToolCalls, res.Raw.Choices[0].Message.ToolCalls)
	}
	tc := res.ToolCalls[0]
	if tc.ID != "call_1" || tc.Type != "function" || tc.Function.Name != "get_weather" || tc.Function.Arguments != `{"city":"Tokyo"}` {
		t.Fatalf("unexpected tool call: %+v", tc)
	}
	googleMap, _ := tc.ExtraContent["google"].(map[string]any)
	if googleMap["thought_signature"] != "sig_abc" {
		t.Fatalf("expected extra_content.google.thought_signature=sig_abc, got %+v", tc.ExtraContent)
	}
}

func TestClient_ChatWithMessages_PopulatesTopLevelToolCallsAndFinishReason(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Gateway-Provider", "gemini")
		_, _ = w.Write([]byte(`{
			"id": "chatcmpl_tc_1",
			"object": "chat.completion",
			"model": "gemini-3.5-flash-lite",
			"choices": [{
				"index": 0,
				"message": {
					"role": "assistant",
					"content": "",
					"tool_calls": [{
						"id": "call_sync_1",
						"type": "function",
						"function": {"name": "get_weather", "arguments": "{\"city\":\"Paris\"}"},
						"extra_content": {"google": {"thought_signature": "sig_sync_1"}}
					}]
				},
				"finish_reason": "tool_calls"
			}],
			"usage": {"prompt_tokens": 9, "completion_tokens": 4, "total_tokens": 13}
		}`))
	}))
	defer srv.Close()

	c := client.New(srv.URL, "test-client-sync-key", client.WithHTTPClient(srv.Client()))
	res, err := c.ChatWithMessages(t.Context(), client.ChatRequest{
		Model:    "gemini/gemini-3.5-flash-lite",
		Messages: []client.Message{{Role: "user", Content: "Paris weather?"}},
	})
	if err != nil {
		t.Fatalf("ChatWithMessages: %v", err)
	}
	if res.FinishReason != "tool_calls" || len(res.ToolCalls) != 1 {
		t.Fatalf("unexpected ChatResult: finish=%q calls=%+v", res.FinishReason, res.ToolCalls)
	}
	googleMap, _ := res.ToolCalls[0].ExtraContent["google"].(map[string]any)
	if googleMap["thought_signature"] != "sig_sync_1" {
		t.Fatalf("unexpected extra_content: %+v", res.ToolCalls[0].ExtraContent)
	}
}
