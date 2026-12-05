package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

func newWiringServer(t *testing.T, mutate func(*config.Config)) *GatewayServer {
	t.Helper()
	cfg := defaultTestConfig()
	cfg.Server.Environment = "test"
	cfg.Auth.DefaultVirtualKey = "sdk-wiring-default-key-8f2c7a1e5b8d4c6f"
	if mutate != nil {
		mutate(cfg)
	}
	gw, err := New(cfg, storage.NewMemoryRepository(), nil, nil)
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	t.Cleanup(func() { _ = gw.Shutdown(context.Background()) })
	return gw
}

func routeSet(gw *GatewayServer) map[string]bool {
	routes := make(map[string]bool)
	_ = chi.Walk(gw.router, func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		routes[method+" "+route] = true
		return nil
	})
	return routes
}

func TestA2ADisabledDoesNotMountWellKnownCard(t *testing.T) {
	gw := newWiringServer(t, func(cfg *config.Config) { cfg.A2A.Enabled = false })
	rec := httptest.NewRecorder()
	gw.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/.well-known/agent-card.json", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 when a2a.enabled=false, got %d", rec.Code)
	}
	if routeSet(gw)["GET /.well-known/agent-card.json"] {
		t.Fatal("expected /.well-known/agent-card.json route to be absent when a2a.enabled=false")
	}
}

func TestLegacyCardDiscoveryRouteIsOptIn(t *testing.T) {
	absent := newWiringServer(t, func(cfg *config.Config) { cfg.A2A.AllowLegacyCardDiscovery = false })
	if routeSet(absent)["GET /.well-known/agent.json"] {
		t.Fatal("legacy discovery route must be absent by default")
	}

	present := newWiringServer(t, func(cfg *config.Config) { cfg.A2A.AllowLegacyCardDiscovery = true })
	if !routeSet(present)["GET /.well-known/agent.json"] {
		t.Fatal("expected legacy discovery route when a2a.allow_legacy_card_discovery=true")
	}
}

func TestA2ATransportToggles(t *testing.T) {
	enabled := newWiringServer(t, func(cfg *config.Config) {
		cfg.A2A.EnableJSONRPC = true
		cfg.A2A.EnableHTTPJSON = true
		cfg.A2A.EnableSubscribePostCompat = false
	})
	if !routeSet(enabled)["POST /a2a/v1/agents/{agentSlug}/"] {
		t.Fatal("expected JSON-RPC route when a2a.enable_jsonrpc=true")
	}
	if !routeSet(enabled)["POST /a2a/v1/agents/{agentSlug}/message:send"] {
		t.Fatal("expected HTTP+JSON route when a2a.enable_http_json=true")
	}
	if routeSet(enabled)["POST /a2a/v1/agents/{agentSlug}/tasks/{taskID}:subscribe"] {
		t.Fatal("expected POST subscribe compat route to be absent by default")
	}

	disabled := newWiringServer(t, func(cfg *config.Config) {
		cfg.A2A.EnableJSONRPC = false
		cfg.A2A.EnableHTTPJSON = true
		cfg.A2A.EnableSubscribePostCompat = true
	})
	disabledRoutes := routeSet(disabled)
	if disabledRoutes["POST /a2a/v1/agents/{agentSlug}/"] {
		t.Fatal("expected JSON-RPC route to be absent when a2a.enable_jsonrpc=false")
	}
	if !disabledRoutes["POST /a2a/v1/agents/{agentSlug}/message:send"] {
		t.Fatal("expected HTTP+JSON route when a2a.enable_http_json=true")
	}
	if !disabledRoutes["POST /a2a/v1/agents/{agentSlug}/tasks/{taskID}:subscribe"] {
		t.Fatal("expected POST subscribe compat route when enabled")
	}
}
