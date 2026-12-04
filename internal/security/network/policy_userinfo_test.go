package network_test

import (
	"errors"
	"net/url"
	"testing"

	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/security/network"
)

func TestPolicyValidateURLRejectsEmbeddedUserinfo(t *testing.T) {
	policy, err := network.NewPolicy(config.OutboundSSRFConfig{AllowedSchemes: []string{"https"}})
	if err != nil {
		t.Fatalf("NewPolicy: %v", err)
	}
	for _, raw := range []string{
		"https://alice:supersecret@webhook.example.com/hook",
		"https://secret-token@api.example.com/v1",
	} {
		parsed, err := url.Parse(raw)
		if err != nil {
			t.Fatalf("parse %q: %v", raw, err)
		}
		if err := policy.ValidateURL(parsed); !errors.Is(err, network.ErrURLUserinfoBlocked) {
			t.Fatalf("ValidateURL(%q) = %v, want ErrURLUserinfoBlocked", raw, err)
		}
	}
	if !network.IsPreDispatchPolicyError(network.ErrURLUserinfoBlocked) {
		t.Fatal("userinfo rejection must be classified as a pre-dispatch policy error")
	}
	clean, err := url.Parse("https://webhook.example.com/hook")
	if err != nil {
		t.Fatal(err)
	}
	if err := policy.ValidateURL(clean); err != nil {
		t.Fatalf("clean URL rejected: %v", err)
	}
}
