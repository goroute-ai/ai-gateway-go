package openai

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/security/network"
)

func TestAdapter_Moderate_ForwardsMultimodalParts(t *testing.T) {
	var captured map[string]any
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := json.NewDecoder(r.Body).Decode(&captured); err != nil {
			t.Errorf("decode body: %v", err)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"modr-1","model":"omni-moderation-latest","results":[{"flagged":false,"categories":{},"category_scores":{}}]}`))
	}))
	defer ts.Close()

	adp := NewAdapter(ts.Client())
	pol, err := network.NewPolicy(config.OutboundSSRFConfig{AllowPrivateNetworks: true, AllowInsecureHTTP: true})
	if err != nil {
		t.Fatalf("network.NewPolicy: %v", err)
	}
	adp.SetSSRFPolicy(pol)
	dep := &domain.Deployment{
		Credential: &domain.ProviderCredential{
			BaseURL:         ts.URL,
			DecryptedAPIKey: "sk-synthetic-test-key",
		},
	}
	resp, err := adp.Moderate(context.Background(), dep, &domain.CanonicalModerationRequest{
		Model: "omni-moderation-latest",
		Input: []string{"hello"},
		Parts: []domain.ModerationContentPart{
			{Type: "text", Text: "hello"},
			{Type: "image_url", ImageURL: "https://cdn.example.com/test.png"},
		},
	})
	if err != nil {
		t.Fatalf("Moderate: %v", err)
	}
	if resp.ID != "modr-1" {
		t.Fatalf("unexpected response: %+v", resp)
	}
	items, ok := captured["input"].([]any)
	if !ok || len(items) != 2 {
		t.Fatalf("expected 2 multimodal input items forwarded, got %#v", captured["input"])
	}
}
