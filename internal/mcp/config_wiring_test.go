package mcp

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/security/network"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

func testMCPPolicy(t *testing.T) *network.Policy {
	t.Helper()
	policy, err := network.NewPolicy(config.OutboundSSRFConfig{
		AllowPrivateNetworks: true,
		AllowInsecureHTTP:    true,
	})
	if err != nil {
		t.Fatalf("network.NewPolicy: %v", err)
	}
	return policy
}

func TestStatefulSessionCompatibilityToggle(t *testing.T) {
	dispatcher := NewTransportDispatcher(testMCPPolicy(t), nil, false)
	dispatcher.SetStatefulSessionOptions(false, 5*time.Minute)

	server := &domain.MCPServer{
		ID:              "mcp_1",
		EndpointURL:     "http://127.0.0.1:1/mcp",
		ProtocolVersion: domain.MCPProtocolVersion20251125,
	}
	_, _, err := dispatcher.Dispatch(context.Background(), server, nil, nil, []byte(`{}`), http.Header{})
	if err == nil {
		t.Fatal("expected 2025 stateful session compat toggle to reject dispatches when disabled")
	}
	if want := "mcp.enable_session_compat_2025"; !strings.Contains(err.Error(), want) {
		t.Fatalf("expected error to reference %q, got %v", want, err)
	}
	if dispatcher.statefulTransport.sessionTTL != 5*time.Minute {
		t.Fatalf("expected session TTL 5m, got %s", dispatcher.statefulTransport.sessionTTL)
	}
}

func TestDefaultTimeoutConfiguration(t *testing.T) {
	dispatcher := NewTransportDispatcher(testMCPPolicy(t), nil, false)
	dispatcher.SetDefaultTimeout(45 * time.Second)
	if dispatcher.defaultRequestTimeout != 45*time.Second {
		t.Fatalf("expected dispatcher default timeout 45s, got %s", dispatcher.defaultRequestTimeout)
	}
	if dispatcher.transportStdio.policy.DefaultTimeout != 45*time.Second {
		t.Fatalf("expected stdio default timeout 45s, got %s", dispatcher.transportStdio.policy.DefaultTimeout)
	}

	redis := storage.NewRedisFabric("", "", 0)
	stateful := NewStatefulStreamableTransport(testMCPPolicy(t), redis)
	if stateful.sessionTTL != 15*time.Minute {
		t.Fatalf("expected built-in 15m session TTL, got %s", stateful.sessionTTL)
	}
	stateful.SetSessionTTL(2 * time.Minute)
	if stateful.sessionTTL != 2*time.Minute {
		t.Fatalf("expected overridden 2m session TTL, got %s", stateful.sessionTTL)
	}
}
