package openai

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/security/network"
)

func TestAuditM16LegacyStreamEOFIsNotSuccess(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = fmt.Fprint(w, "data: {\"id\":\"chunk-1\",\"object\":\"text_completion\",\"choices\":[{\"index\":0,\"text\":\"partial\"}]}\n\n")
	}))
	defer server.Close()
	policy, err := network.NewPolicy(config.OutboundSSRFConfig{AllowPrivateNetworks: true, AllowInsecureHTTP: true})
	if err != nil {
		t.Fatal(err)
	}
	adp := NewAdapter(server.Client())
	adp.SetSSRFPolicy(policy)
	ch, err := adp.StreamTextCompletion(context.Background(), &domain.Deployment{Credential: &domain.ProviderCredential{
		Provider: domain.ProviderOpenAI, BaseURL: server.URL, DecryptedAPIKey: "sk-synthetic-m16",
	}}, &domain.CanonicalCompletionRequest{Model: "synthetic-completion", Prompt: domain.CompletionPrompt{Strings: []string{"hello"}}})
	if err != nil {
		t.Fatal(err)
	}
	first, ok := <-ch
	if !ok || first.Err != nil || len(first.Choices) != 1 {
		t.Fatalf("expected partial chunk before terminal error: %+v", first)
	}
	terminal, ok := <-ch
	if !ok || terminal.Err == nil {
		t.Fatalf("expected terminal error after EOF without DONE: %+v", terminal)
	}
	gatewayErr, ok := terminal.Err.(*domain.GatewayError)
	if !ok || gatewayErr.Code != "upstream_stream_incomplete" {
		t.Fatalf("unexpected terminal error: %#v", terminal.Err)
	}
	if _, open := <-ch; open {
		t.Fatal("terminal error did not close the stream")
	}
}
