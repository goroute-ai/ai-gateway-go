package storage

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/security/network"
)

func TestRDSIAMSTS_DoesNotFollowRedirects(t *testing.T) {
	var sinkHits atomic.Int64
	sink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		sinkHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer sink.Close()

	stsRedirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, sink.URL+"/steal", http.StatusTemporaryRedirect)
	}))
	defer stsRedirect.Close()

	pol, err := network.NewPolicy(config.OutboundSSRFConfig{
		AllowPrivateNetworks: true,
		AllowInsecureHTTP:    true,
		MaxRedirects:         5,
	})
	if err != nil {
		t.Fatalf("NewPolicy: %v", err)
	}

	t.Run("AssumeRoleWithWebIdentity", func(t *testing.T) {
		_, err := BuildRDSIAMAuthToken(context.Background(), RDSIAMConfig{
			Enabled:          true,
			Host:             "db.internal",
			Region:           "us-east-1",
			DBUser:           "gateway",
			RoleARN:          "arn:aws:iam::123456789012:role/test",
			WebIdentityToken: "synthetic-oidc-jwt-value",
			STSEndpoint:      stsRedirect.URL,
			NetPolicy:        pol,
		})
		if err == nil {
			t.Fatal("expected AssumeRoleWithWebIdentity to reject 307 redirect")
		}
	})

	t.Run("AssumeRole", func(t *testing.T) {
		_, err := BuildRDSIAMAuthToken(context.Background(), RDSIAMConfig{
			Enabled:         true,
			Host:            "db.internal",
			Region:          "us-east-1",
			DBUser:          "gateway",
			RoleARN:         "arn:aws:iam::123456789012:role/test",
			AccessKeyID:     "SYNTHETICACCESSKEYID",
			SecretAccessKey: "synthetic-secret-key-for-test",
			STSEndpoint:     stsRedirect.URL,
			NetPolicy:       pol,
		})
		if err == nil {
			t.Fatal("expected AssumeRole to reject 307 redirect")
		}
	})

	if sinkHits.Load() != 0 {
		t.Fatalf("expected STS client to never follow redirects, got %d sink hits", sinkHits.Load())
	}
}
