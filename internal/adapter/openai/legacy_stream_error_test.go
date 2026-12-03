package openai

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/goroute-ai/ai-gateway-go/internal/adapter"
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

func TestOpenAI_LegacyStreamCompletion_RequireStreamDoneToggle(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte("data: {\"id\":\"cmpl-fin\",\"object\":\"text_completion\",\"model\":\"gpt-3.5-turbo-instruct\",\"choices\":[{\"index\":0,\"text\":\"done\",\"finish_reason\":\"stop\"}]}\n\n"))
		// Clean EOF after finish_reason without [DONE].
	}))
	defer srv.Close()

	policy, err := network.NewPolicy(config.OutboundSSRFConfig{AllowPrivateNetworks: true, AllowInsecureHTTP: true})
	if err != nil {
		t.Fatal(err)
	}
	adp := NewAdapter(srv.Client())
	adp.SetSSRFPolicy(policy)
	dep := &domain.Deployment{
		ID:          "dep-legacy-fin",
		GlobalModel: &domain.GlobalModel{Provider: domain.ProviderOpenAI, ModelName: "gpt-3.5-turbo-instruct"},
		Credential:  &domain.ProviderCredential{BaseURL: srv.URL, DecryptedAPIKey: strings.Join([]string{"mock", "legacy", "key"}, "-")},
	}
	req := &domain.CanonicalCompletionRequest{
		Model:  "gpt-3.5-turbo-instruct",
		Prompt: domain.CompletionPrompt{Strings: []string{"hello"}},
	}

	// Default (require_stream_done=false): clean EOF after finish_reason succeeds.
	chDefault, err := adp.StreamTextCompletion(t.Context(), dep, req)
	if err != nil {
		t.Fatalf("StreamTextCompletion default: %v", err)
	}
	for chunk := range chDefault {
		if chunk.Err != nil {
			t.Fatalf("expected clean EOF after finish_reason to succeed by default, got error: %v", chunk.Err)
		}
	}

	// Strict mode (require_stream_done=true): missing [DONE] fails closed.
	strictCtx := adapter.WithRequireStreamDone(t.Context(), true)
	chStrict, err := adp.StreamTextCompletion(strictCtx, dep, req)
	if err != nil {
		t.Fatalf("StreamTextCompletion strict: %v", err)
	}
	var strictErr error
	for chunk := range chStrict {
		if chunk.Err != nil {
			strictErr = chunk.Err
		}
	}
	if strictErr == nil {
		t.Fatal("expected terminal error chunk when require_stream_done=true and [DONE] is absent")
	}
}
