package server

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"

	"github.com/goroute-ai/ai-gateway-go/internal/auth"
	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

type writeTrackingRepo struct {
	*storage.MemoryRepository
	writes          atomic.Int64
	conflictKeyOnce atomic.Bool
}

func (r *writeTrackingRepo) CreateOrganization(ctx context.Context, org *domain.Organization) error {
	r.writes.Add(1)
	return r.MemoryRepository.CreateOrganization(ctx, org)
}

func (r *writeTrackingRepo) CreateVirtualKey(ctx context.Context, vk *domain.VirtualKey) error {
	r.writes.Add(1)
	if r.conflictKeyOnce.CompareAndSwap(true, false) {
		return fmt.Errorf("create virtual key %q: %w", vk.ID, storage.ErrConflict)
	}
	return r.MemoryRepository.CreateVirtualKey(ctx, vk)
}

func (r *writeTrackingRepo) UpsertGlobalModel(ctx context.Context, m *domain.GlobalModel) error {
	r.writes.Add(1)
	return r.MemoryRepository.UpsertGlobalModel(ctx, m)
}

func (r *writeTrackingRepo) CreateProviderCredential(ctx context.Context, cred *domain.ProviderCredential) error {
	r.writes.Add(1)
	return r.MemoryRepository.CreateProviderCredential(ctx, cred)
}

func (r *writeTrackingRepo) CreateModelGroup(ctx context.Context, mg *domain.ModelGroup) error {
	r.writes.Add(1)
	return r.MemoryRepository.CreateModelGroup(ctx, mg)
}

func (r *writeTrackingRepo) CreateDeployment(ctx context.Context, d *domain.Deployment) error {
	r.writes.Add(1)
	return r.MemoryRepository.CreateDeployment(ctx, d)
}

func (r *writeTrackingRepo) CreateGuardrailDefinition(ctx context.Context, def *domain.GuardrailDefinition) error {
	r.writes.Add(1)
	return r.MemoryRepository.CreateGuardrailDefinition(ctx, def)
}

func TestServerNew_PureWiringUntilBootstrap(t *testing.T) {
	var nilServer *GatewayServer
	if err := nilServer.Bootstrap(t.Context()); err != nil {
		t.Fatalf("nil Bootstrap: %v", err)
	}
	nilServer.Warmup(t.Context())

	enabledTrue := true
	cfg := defaultTestConfig()
	cfg.Server.Environment = "test"
	cfg.Auth.DefaultOrgID = "org_default"
	cfg.Auth.DefaultVirtualKey = "sk-gw-pure-wiring-test-key-0123456789"
	cfg.ModelList = []config.ModelListEntry{
		{
			ModelName: "fast",
			ModelParams: config.ModelParams{
				Model:  "openai/gpt-4o-mini",
				APIKey: "sk-test-pure-wiring-openai",
			},
		},
	}
	cfg.Guardrails.Definitions = []config.GuardrailDefinitionConfig{
		{
			Name:       "boot-webhook",
			Provider:   "generic_http",
			EventHooks: []string{"pre_call"},
			Enabled:    &enabledTrue,
			Config:     map[string]any{"url": "https://guard.example.test/eval"},
		},
	}

	repo := &writeTrackingRepo{MemoryRepository: storage.NewMemoryRepository()}
	gw, err := New(cfg, repo, nil, nil)
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	t.Cleanup(func() { _ = gw.Shutdown(t.Context()) })

	// server.New must be pure in-memory wiring: ZERO repository writes before Bootstrap.
	if got := repo.writes.Load(); got != 0 {
		t.Fatalf("expected 0 repository writes during server.New, got %d", got)
	}
	if _, err := repo.GetOrganization(t.Context(), "org_default"); err == nil {
		t.Fatalf("expected org_default not to exist before Bootstrap")
	}

	// Bootstrap seeds org, default virtual key, declarative model_list, and guardrails.
	if err := gw.Bootstrap(t.Context()); err != nil {
		t.Fatalf("Bootstrap: %v", err)
	}
	if got := repo.writes.Load(); got == 0 {
		t.Fatalf("expected Bootstrap to persist seeded entities")
	}
	if _, err := repo.GetOrganization(t.Context(), "org_default"); err != nil {
		t.Fatalf("expected org_default after Bootstrap: %v", err)
	}
	if _, err := repo.GetVirtualKeyByHash(t.Context(), auth.HashKey(cfg.Auth.DefaultVirtualKey)); err != nil {
		t.Fatalf("expected default virtual key after Bootstrap: %v", err)
	}
	if _, err := repo.GetModelGroupByAlias(t.Context(), "org_default", "fast"); err != nil {
		t.Fatalf("expected model group 'fast' after Bootstrap: %v", err)
	}
	defs, err := repo.ListGuardrailDefinitions(t.Context(), "org_default", false)
	if err != nil || len(defs) != 1 || defs[0].Name != "boot-webhook" {
		t.Fatalf("expected 1 seeded guardrail definition after Bootstrap, got %+v err=%v", defs, err)
	}

	// Repeated Bootstrap and Warmup are idempotent.
	if err := gw.Bootstrap(t.Context()); err != nil {
		t.Fatalf("second Bootstrap: %v", err)
	}
	gw.Warmup(t.Context())
}

func TestServerBootstrap_IgnoresConcurrentDefaultVirtualKeyConflict(t *testing.T) {
	cfg := defaultTestConfig()
	cfg.Server.Environment = "test"
	cfg.Auth.DefaultOrgID = "org_default"
	cfg.Auth.DefaultVirtualKey = "sk-gw-conflict-test-key-0123456789ab"

	repo := &writeTrackingRepo{MemoryRepository: storage.NewMemoryRepository()}
	repo.conflictKeyOnce.Store(true)

	gw, err := New(cfg, repo, nil, nil)
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	t.Cleanup(func() { _ = gw.Shutdown(t.Context()) })

	if err := gw.Bootstrap(t.Context()); err != nil {
		t.Fatalf("expected Bootstrap to ignore storage.ErrConflict on concurrent vk_default creation, got %v", err)
	}
}

type catalogueSeedingRepo struct {
	*storage.MemoryRepository
	seedCalls atomic.Int64
	seededCnt atomic.Int64
	seedErr   error
}

func (r *catalogueSeedingRepo) SeedGlobalCatalogue(_ context.Context, models []*domain.GlobalModel) error {
	r.seedCalls.Add(1)
	r.seededCnt.Store(int64(len(models)))
	return r.seedErr
}

func TestServerBootstrap_SeedsGlobalCatalogueAndPropagatesError(t *testing.T) {
	cfg := defaultTestConfig()
	cfg.Server.Environment = "test"

	repo := &catalogueSeedingRepo{MemoryRepository: storage.NewMemoryRepository()}
	gw, err := New(cfg, repo, nil, nil)
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	t.Cleanup(func() { _ = gw.Shutdown(t.Context()) })

	if repo.seedCalls.Load() != 0 {
		t.Fatalf("expected 0 SeedGlobalCatalogue calls during server.New, got %d", repo.seedCalls.Load())
	}
	if err := gw.Bootstrap(t.Context()); err != nil {
		t.Fatalf("Bootstrap: %v", err)
	}
	if repo.seedCalls.Load() != 1 || repo.seededCnt.Load() == 0 {
		t.Fatalf("expected 1 SeedGlobalCatalogue call with default models, got calls=%d count=%d", repo.seedCalls.Load(), repo.seededCnt.Load())
	}

	injected := errors.New("catalogue batch failed")
	failRepo := &catalogueSeedingRepo{MemoryRepository: storage.NewMemoryRepository(), seedErr: injected}
	failGW, err := New(cfg, failRepo, nil, nil)
	if err != nil {
		t.Fatalf("server.New (fail): %v", err)
	}
	t.Cleanup(func() { _ = failGW.Shutdown(t.Context()) })

	if err := failGW.Bootstrap(t.Context()); !errors.Is(err, injected) {
		t.Fatalf("expected Bootstrap to propagate SeedGlobalCatalogue error, got %v", err)
	}
}
