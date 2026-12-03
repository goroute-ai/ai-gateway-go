package openai

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/security/network"
)

func makeOpenAIMediaDeployment(baseURL string) *domain.Deployment {
	return &domain.Deployment{
		ID:             "dep-openai-media",
		DeploymentName: "dep-openai-media",
		GlobalModel:    &domain.GlobalModel{Provider: domain.ProviderOpenAI, ModelName: "dall-e-3"},
		Credential: &domain.ProviderCredential{
			ID:              "cred-openai-media",
			Provider:        domain.ProviderOpenAI,
			BaseURL:         baseURL,
			DecryptedAPIKey: strings.Join([]string{"mock", "media", "key"}, "-"),
		},
	}
}

func newLocalTestOpenAIAdapter(t *testing.T, timeout time.Duration) *Adapter {
	t.Helper()
	policy, err := network.NewPolicy(config.OutboundSSRFConfig{
		AllowPrivateNetworks: true,
		AllowInsecureHTTP:    true,
	})
	if err != nil {
		t.Fatalf("NewPolicy: %v", err)
	}
	client := network.NewHTTPClientWithTimeouts(policy, timeout, timeout, timeout, nil)
	adp := NewAdapter(client)
	adp.SetSSRFPolicy(policy)
	return adp
}

func TestOpenAI_Image_TimeoutSingleAttemptAmbiguous(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		time.Sleep(150 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	adp := newLocalTestOpenAIAdapter(t, 50*time.Millisecond)
	_, err := adp.GenerateImage(t.Context(), makeOpenAIMediaDeployment(srv.URL), &domain.CanonicalImageRequest{
		Model:  "dall-e-3",
		Prompt: "timeout test",
	})
	if err == nil {
		t.Fatalf("expected timeout error")
	}
	if hits.Load() != 1 {
		t.Fatalf("expected exactly 1 upstream request, got %d", hits.Load())
	}
	var gwErr *domain.GatewayError
	if !errors.As(err, &gwErr) || gwErr.DefinitelyNotAccepted {
		t.Fatalf("timeout error must not be marked DefinitelyNotAccepted, got %+v", err)
	}
}

func TestOpenAI_Image_Malformed200JSONIsAmbiguous(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"data": [truncated`))
	}))
	defer srv.Close()

	adp := newLocalTestOpenAIAdapter(t, 2*time.Second)
	_, err := adp.GenerateImage(t.Context(), makeOpenAIMediaDeployment(srv.URL), &domain.CanonicalImageRequest{
		Model:  "dall-e-3",
		Prompt: "bad json test",
	})
	if err == nil {
		t.Fatalf("expected unmarshal error")
	}
	if hits.Load() != 1 {
		t.Fatalf("expected exactly 1 upstream request, got %d", hits.Load())
	}
	var gwErr *domain.GatewayError
	if !errors.As(err, &gwErr) || gwErr.DefinitelyNotAccepted {
		t.Fatalf("200 invalid JSON must not be marked DefinitelyNotAccepted, got %+v", err)
	}
}

func TestOpenAI_Speech_503AmbiguousAnd401PreDispatch(t *testing.T) {
	var hits atomic.Int32
	var status atomic.Int32
	status.Store(http.StatusServiceUnavailable)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(int(status.Load()))
		_, _ = w.Write([]byte(`{"error":{"message":"upstream"}}`))
	}))
	defer srv.Close()

	adp := newLocalTestOpenAIAdapter(t, 2*time.Second)
	dep := makeOpenAIMediaDeployment(srv.URL)
	dep.GlobalModel.ModelName = "tts-1"

	rc, _, err := adp.GenerateSpeech(t.Context(), dep, &domain.CanonicalAudioSpeechRequest{
		Model: "tts-1", Input: "hello", Voice: "alloy",
	})
	if rc != nil {
		_ = rc.Close()
	}
	var gwErr *domain.GatewayError
	if !errors.As(err, &gwErr) || gwErr.DefinitelyNotAccepted {
		t.Fatalf("expected 503 to be ambiguous (DefinitelyNotAccepted=false), got %+v", err)
	}
	if hits.Load() != 1 {
		t.Fatalf("expected 1 wire call on 503, got %d", hits.Load())
	}

	status.Store(http.StatusUnauthorized)
	rc2, _, err2 := adp.GenerateSpeech(t.Context(), dep, &domain.CanonicalAudioSpeechRequest{
		Model: "tts-1", Input: "hello", Voice: "alloy",
	})
	if rc2 != nil {
		_ = rc2.Close()
	}
	var authErr *domain.GatewayError
	if !errors.As(err2, &authErr) || !authErr.AuthFailure || !authErr.DefinitelyNotAccepted {
		t.Fatalf("expected 401 to set AuthFailure and DefinitelyNotAccepted, got %+v", err2)
	}
}

func TestOpenAI_Image_SSRFBlockIsDefinitelyNotAccepted(t *testing.T) {
	strictPolicy, err := network.NewPolicy(config.OutboundSSRFConfig{
		AllowPrivateNetworks: false,
		AllowInsecureHTTP:    false,
	})
	if err != nil {
		t.Fatalf("NewPolicy: %v", err)
	}
	client := network.NewHTTPClientWithTimeouts(strictPolicy, time.Second, time.Second, time.Second, nil)
	adp := NewAdapter(client)
	adp.SetSSRFPolicy(strictPolicy)

	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	_, err = adp.GenerateImage(ctx, makeOpenAIMediaDeployment("http://127.0.0.1:1/v1"), &domain.CanonicalImageRequest{
		Model:  "dall-e-3",
		Prompt: "blocked destination",
	})
	var gwErr *domain.GatewayError
	if !errors.As(err, &gwErr) || !gwErr.DefinitelyNotAccepted {
		t.Fatalf("expected pre-dispatch SSRF/base-URL rejection to set DefinitelyNotAccepted=true, got %+v", err)
	}
}
