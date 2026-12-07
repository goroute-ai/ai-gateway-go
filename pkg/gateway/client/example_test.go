package client_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"

	"github.com/goroute-ai/ai-gateway-go/pkg/gateway/client"
)

func ExampleNew() {
	c := client.New(
		"https://gateway.example.com/",
		"sk-gw-example-key",
		client.WithMaxResponseBytes(4<<20),
	)
	fmt.Println(c.BaseURL(), c.APIKey() != "", c.MaxResponseBytes())
	// Output: https://gateway.example.com true 4194304
}

func ExampleClient_WithKey() {
	admin := client.New(
		"https://gateway.example.com",
		"sk-gw-example-admin",
	)
	scoped := admin.WithKey("sk-gw-example-virtual")
	fmt.Println(admin.AdminKey() != "", scoped.AdminKey() == "", scoped.APIKey())
	// Output: true true sk-gw-example-virtual
}

func ExampleClient_Chat() {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Gateway-Provider", "openai")
		w.Header().Set("X-Gateway-Cost-Micros", "1500")
		_, _ = w.Write([]byte(`{
			"id": "chatcmpl-example",
			"object": "chat.completion",
			"model": "gpt-4o-mini",
			"choices": [{"index": 0, "message": {"role": "assistant", "content": "pong"}, "finish_reason": "stop"}],
			"usage": {"prompt_tokens": 4, "completion_tokens": 1, "total_tokens": 5}
		}`))
	}))
	defer srv.Close()

	c := client.New(srv.URL, "sk-gw-example", client.WithHTTPClient(srv.Client()))
	res, err := c.Chat(context.Background(), "gpt-4o-mini", "ping")
	if err != nil {
		fmt.Println("error:", err)
		return
	}
	fmt.Println(res.Provider, res.Content, res.CostMicros)
	// Output: openai pong 1500
}

func ExampleClient_StreamChat() {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("X-Gateway-Provider", "anthropic")
		_, _ = w.Write([]byte("data: {\"model\":\"claude-sonnet-4\",\"choices\":[{\"delta\":{\"content\":\"Hello, \"}}]}\n\n"))
		_, _ = w.Write([]byte("data: {\"model\":\"claude-sonnet-4\",\"choices\":[{\"delta\":{\"content\":\"world!\"}}],\"usage\":{\"total_tokens\":6}}\n\n"))
		_, _ = w.Write([]byte("data: [DONE]\n\n"))
	}))
	defer srv.Close()

	c := client.New(srv.URL, "sk-gw-example", client.WithHTTPClient(srv.Client()))
	var chunks int
	res, err := c.StreamChat(context.Background(), "claude-sonnet-4", "greet", func(delta string) error {
		chunks++
		return nil
	})
	if err != nil {
		fmt.Println("error:", err)
		return
	}
	fmt.Println(chunks, res.Provider, res.Content, res.Usage.TotalTokens)
	// Output: 2 anthropic Hello, world! 6
}

func ExampleClient_Tokenize() {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"model":"gpt-4o-mini","profile":"o200k_base","count":4,"total_tokens":4}`))
	}))
	defer srv.Close()

	c := client.New(srv.URL, "sk-gw-example", client.WithHTTPClient(srv.Client()))
	res, err := c.Tokenize(context.Background(), client.TokenizeRequest{
		Model:  "gpt-4o-mini",
		Prompt: "GoRoute AI Gateway",
	})
	if err != nil {
		fmt.Println("error:", err)
		return
	}
	fmt.Println(res.Model, res.Profile, res.TotalTokens)
	// Output: gpt-4o-mini o200k_base 4
}
