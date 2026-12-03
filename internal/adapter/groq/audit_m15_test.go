package groq

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/security/network"
)

func TestAuditM15GenerateSpeechErrorsRemainSingleCall(t *testing.T) {
	for _, mode := range []string{"http_500", "network_response_loss"} {
		t.Run(mode, func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if mode == "network_response_loss" {
					conn, _, err := w.(http.Hijacker).Hijack()
					if err != nil {
						t.Errorf("hijack: %v", err)
						return
					}
					_ = conn.Close()
					return
				}
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = fmt.Fprint(w, `{"error":{"message":"synthetic groq failure"}}`)
			}))
			defer server.Close()

			adp := NewAdapter(server.Client())
			policy, err := network.NewPolicy(config.OutboundSSRFConfig{AllowPrivateNetworks: true, AllowInsecureHTTP: true})
			if err != nil {
				t.Fatal(err)
			}
			adp.SetSSRFPolicy(policy)
			dep := &domain.Deployment{Credential: &domain.ProviderCredential{
				Provider: domain.ProviderGroq, BaseURL: server.URL, DecryptedAPIKey: "sk-synthetic-groq-m15",
			}}
			stream, _, err := adp.GenerateSpeech(context.Background(), dep, &domain.CanonicalAudioSpeechRequest{
				Model: "synthetic-tts", Input: "synthetic speech", Voice: "alloy",
			})
			if stream != nil {
				_ = stream.Close()
			}
			if err == nil {
				t.Fatal("expected synthetic Groq failure")
			}
			var gatewayErr *domain.GatewayError
			if !errors.As(err, &gatewayErr) || !gatewayErr.Retryable {
				t.Fatalf("expected retryable provider error for router policy coverage, got %#v", err)
			}
			if calls.Load() != 1 {
				t.Fatalf("adapter made %d upstream calls", calls.Load())
			}
		})
	}
}
