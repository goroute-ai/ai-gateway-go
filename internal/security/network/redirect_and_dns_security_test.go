package network

import (
	"errors"
	"net"
	"net/http"
	"net/url"
	"testing"

	"github.com/goroute-ai/ai-gateway-go/internal/config"
)

func TestValidateResolvedIP_BlocksNonLoopbackDomainResolvingToLoopback(t *testing.T) {
	pol, err := NewPolicy(config.OutboundSSRFConfig{
		AllowLoopbackHTTP:    true,
		AllowPrivateNetworks: false,
	})
	if err != nil {
		t.Fatalf("NewPolicy: %v", err)
	}
	loopbackIP := net.ParseIP("127.0.0.1")

	if err := pol.ValidateResolvedIP("localhost", loopbackIP); err != nil {
		t.Fatalf("expected localhost -> 127.0.0.1 to be permitted, got %v", err)
	}
	if err := pol.ValidateResolvedIP("127.0.0.1", loopbackIP); err != nil {
		t.Fatalf("expected 127.0.0.1 literal to be permitted, got %v", err)
	}
	if err := pol.ValidateResolvedIP("evil.example.com", loopbackIP); err == nil {
		t.Fatalf("expected non-loopback hostname resolving to 127.0.0.1 to be rejected")
	}
}

func TestWrapCheckRedirect_StripsSensitiveHeadersCrossOriginAndSubdomain(t *testing.T) {
	pol, err := NewPolicy(config.OutboundSSRFConfig{})
	if err != nil {
		t.Fatalf("NewPolicy: %v", err)
	}
	check := WrapCheckRedirect(pol, nil)

	originURL, _ := url.Parse("https://api.example.com/v1/chat")
	subURL, _ := url.Parse("https://untrusted.api.example.com/leak")
	prevReq := &http.Request{URL: originURL}
	nextReq := &http.Request{
		URL: subURL,
		Header: http.Header{
			"Authorization":           []string{"Bearer super-secret"},
			"Cookie":                  []string{"session=secret"},
			"X-Auth-Token":            []string{"tok-123"},
			"X-Vault-Token":           []string{"hvs.secret"},
			"X-GoRoute-Signature-256": []string{"sha256=abc"},
			"OpenAI-Organization":     []string{"org-1"},
			"OpenAI-Project":          []string{"proj-1"},
			"Accept":                  []string{"application/json"},
		},
	}

	if err := check(nextReq, []*http.Request{prevReq}); err != nil {
		t.Fatalf("unexpected redirect error: %v", err)
	}
	for _, stripped := range []string{
		"Authorization", "Cookie", "X-Auth-Token", "X-Vault-Token",
		"X-GoRoute-Signature-256", "OpenAI-Organization", "OpenAI-Project",
	} {
		if got := nextReq.Header.Get(stripped); got != "" {
			t.Fatalf("expected header %s to be stripped on cross-origin redirect, got %q", stripped, got)
		}
	}
	if got := nextReq.Header.Get("Accept"); got != "application/json" {
		t.Fatalf("expected safe Accept header to remain, got %q", got)
	}
	if err := NoRedirectCheckRedirect(nextReq, []*http.Request{prevReq}); !errors.Is(err, http.ErrUseLastResponse) {
		t.Fatalf("expected http.ErrUseLastResponse, got %v", err)
	}

	noRedirClient := NewNoRedirectHTTPClient(pol)
	if noRedirClient.CheckRedirect == nil {
		t.Fatalf("expected NewNoRedirectHTTPClient to install CheckRedirect")
	}
	if err := noRedirClient.CheckRedirect(nextReq, []*http.Request{prevReq}); !errors.Is(err, http.ErrUseLastResponse) {
		t.Fatalf("expected NewNoRedirectHTTPClient to return http.ErrUseLastResponse, got %v", err)
	}
}
