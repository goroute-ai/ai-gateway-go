package mcp

import (
	"testing"

	"github.com/goroute-ai/ai-gateway-go/internal/auth"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/guardrails"
	"github.com/goroute-ai/ai-gateway-go/internal/mcp/spec"
	"github.com/goroute-ai/ai-gateway-go/internal/ratelimit"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

func TestNewHubWithDeps(t *testing.T) {
	t.Parallel()

	repo := storage.NewMemoryRepository()
	rbac := auth.NewRBACEngine(repo)
	gr := guardrails.NewEngine(repo)
	lim := ratelimit.NewLimiter(nil, 60, 300)
	cache := NewMCPCache([]byte("test-cache-secret"), nil)
	subs := NewSubscriptionManager(nil)
	settings := domain.MCPRuntimeSettings{
		ActiveProtocolVersion:  spec.DefaultVersion,
		StrictSchemaValidation: true,
		UpdatedBy:              "test",
	}

	h := NewHubWithDeps(HubDeps{
		Store:                repo,
		RBAC:                 rbac,
		Cache:                cache,
		Subscriptions:        subs,
		Guardrails:           gr,
		Limiter:              lim,
		RuntimeSettings:      &settings,
		ScopedResourcePolicy: " Deny_Unless_Wildcard ",
		MaxBatchSize:         16,
	})

	if h.Cache() != cache || h.Subscriptions() != subs || h.Guardrails() != gr || h.Limiter() != lim {
		t.Fatal("expected cache, subscriptions, guardrails, and limiter to be wired")
	}
	if h.ProgressiveDiscovery() == nil {
		t.Fatal("expected default ProgressiveDiscoveryManager to be created")
	}
	if h.scopedResourcePolicy != "deny_unless_wildcard" {
		t.Fatalf("scopedResourcePolicy = %q, want deny_unless_wildcard", h.scopedResourcePolicy)
	}
	if h.effectiveMaxBatchSize() != 16 {
		t.Fatalf("effectiveMaxBatchSize() = %d, want 16", h.effectiveMaxBatchSize())
	}
	gotSettings := h.RuntimeSettings()
	if !gotSettings.StrictSchemaValidation || gotSettings.UpdatedBy != "test" {
		t.Fatalf("unexpected runtime settings: %+v", gotSettings)
	}
}
