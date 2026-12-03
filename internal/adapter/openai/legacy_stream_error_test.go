package openai

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/security/network"
)

func TestOpenAI_LegacyStreamCompletion_TruncatedEOFEmitsErrorChunk(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte("data: {\"id\":\"cmpl-trunc\",\"object\":\"text_completion\",\"model\":\"gpt-3.5-turbo-instruct\",\"choices\":[{\"index\":0,\"text\":\"partial\",\"finish_reason\":null}]}\n\n"))
		// Close without [DONE] or finish_reason.
	}))
	defer srv.Close()

	policy, err := network.NewPolicy(config.OutboundSSRFConfig{AllowPrivateNetworks: true, AllowInsecureHTTP: true})
	if err != nil {
		t.Fatal(err)
	}
	adp := NewAdapter(srv.Client())
	adp.SetSSRFPolicy(policy)

	dep := &domain.Deployment{
		ID:          "dep-legacy-trunc",
		GlobalModel: &domain.GlobalModel{Provider: domain.ProviderOpenAI, ModelName: "gpt-3.5-turbo-instruct"},
		Credential:  &domain.ProviderCredential{BaseURL: srv.URL, DecryptedAPIKey: strings.Join([]string{"mock", "legacy", "key"}, "-")},
	}

	ch, err := adp.StreamTextCompletion(t.Context(), dep, &domain.CanonicalCompletionRequest{
		Model:  "gpt-3.5-turbo-instruct",
		Prompt: domain.CompletionPrompt{Strings: []string{"hello"}},
	})
	if err != nil {
		t.Fatalf("StreamTextCompletion: %v", err)
	}

	var sawText bool
	var streamErr error
	for chunk := range ch {
		if chunk.Err != nil {
			streamErr = chunk.Err
			continue
		}
		if len(chunk.Choices) > 0 && chunk.Choices[0].Delta.Content == "partial" {
			sawText = true
		}
	}
	if !sawText {
		t.Fatalf("expected partial text chunk before truncation")
	}
	if streamErr == nil {
		t.Fatalf("expected terminal stream error chunk on truncated SSE without [DONE]")
	}
}
