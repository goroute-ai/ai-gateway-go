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
