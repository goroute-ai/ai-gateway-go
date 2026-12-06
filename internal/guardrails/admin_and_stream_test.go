package guardrails

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
)

type memoryGuardrailAdminStore struct {
	orgs     map[string]*domain.Organization
	defs     map[string]*domain.GuardrailDefinition
	policies map[string]*domain.GuardrailPolicy
}

var errGuardrailNotFound = errors.New("not found")

func newMemoryGuardrailAdminStore() *memoryGuardrailAdminStore {
	return &memoryGuardrailAdminStore{
		orgs:     make(map[string]*domain.Organization),
		defs:     make(map[string]*domain.GuardrailDefinition),
		policies: make(map[string]*domain.GuardrailPolicy),
	}
}

func (m *memoryGuardrailAdminStore) GetOrganization(_ context.Context, id string) (*domain.Organization, error) {
	if org, ok := m.orgs[id]; ok {
		return org, nil
	}
	return nil, errGuardrailNotFound
}

func (m *memoryGuardrailAdminStore) CreateOrganization(_ context.Context, org *domain.Organization) error {
	m.orgs[org.ID] = org
	return nil
}

func (m *memoryGuardrailAdminStore) CreateGuardrailDefinition(_ context.Context, def *domain.GuardrailDefinition) error {
	cp := *def
	m.defs[def.ID] = &cp
	return nil
}

func (m *memoryGuardrailAdminStore) ListGuardrailDefinitions(_ context.Context, orgID string, enabledOnly bool) ([]*domain.GuardrailDefinition, error) {
	var out []*domain.GuardrailDefinition
	for _, d := range m.defs {
		if d.OrgID != orgID {
			continue
		}
		if enabledOnly && !d.Enabled {
			continue
		}
		cp := *d
		out = append(out, &cp)
	}
	return out, nil
}

func (m *memoryGuardrailAdminStore) GetGuardrailDefinition(_ context.Context, id string) (*domain.GuardrailDefinition, error) {
	if d, ok := m.defs[id]; ok {
		cp := *d
		return &cp, nil
	}
	return nil, errGuardrailNotFound
}

func (m *memoryGuardrailAdminStore) UpdateGuardrailDefinition(_ context.Context, def *domain.GuardrailDefinition) error {
	cp := *def
	m.defs[def.ID] = &cp
	return nil
}

func (m *memoryGuardrailAdminStore) DeleteGuardrailDefinition(_ context.Context, id string) error {
	delete(m.defs, id)
	return nil
}

func (m *memoryGuardrailAdminStore) GetGuardrailPolicy(_ context.Context, orgID string) (*domain.GuardrailPolicy, error) {
	return m.policies[orgID], nil
}

func TestAdminServiceCRUDSeedAndSimulate(t *testing.T) {
	ctx := context.Background()
	store := newMemoryGuardrailAdminStore()
	engine := NewEngine(store)

	svc := NewAdminService(AdminServiceDeps{
		Store:      store,
		Engine:     engine,
		IsNotFound: func(err error) bool { return errors.Is(err, errGuardrailNotFound) },
		HasProvider: func(provider string) (bool, []string) {
			return provider == "webhook", []string{"webhook"}
		},
		EncryptSecrets: func(_, _, plaintext string) (string, string, error) {
			return "enc:" + plaintext, "dek:1", nil
		},
	})

	allowAll := func(orgID string, _ bool) (*domain.OperatorContext, error) {
		return &domain.OperatorContext{
			ActorID: "admin_1",
			Role:    domain.OperatorRolePlatformAdmin,
			OrgID:   orgID,
		}, nil
	}

	if err := svc.SeedDefinitions(ctx, "org_default", []SeedDefinitionInput{{
		Name:       "Seeded Webhook",
		Provider:   "webhook",
		EventHooks: []string{"pre_call"},
		Secrets:    map[string]any{"api_key": "synthetic-secret"},
	}}); err != nil {
		t.Fatalf("SeedDefinitions failed: %v", err)
	}

	// Secret in plaintext config must be rejected.
	if _, err := svc.CreateDefinition(ctx, "org_default", DefinitionWriteInput{
		Name:     "Bad",
		Provider: "webhook",
		Config:   map[string]any{"api_key": "leaked"},
	}, allowAll); err == nil {
		t.Fatalf("expected error for secret in config")
	} else if gwErr, ok := errors.AsType[*domain.GatewayError](err); !ok || gwErr.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 error, got %v", err)
	}

	created, err := svc.CreateDefinition(ctx, "org_default", DefinitionWriteInput{
		Name:     "Custom Webhook",
		Provider: "webhook",
		Secrets:  map[string]any{"token": "synthetic-token"},
	}, allowAll)
	if err != nil {
		t.Fatalf("CreateDefinition failed: %v", err)
	}
	if !created.HasSecrets {
		t.Fatalf("expected HasSecrets=true")
	}

	listed, err := svc.ListDefinitions(ctx, "org_default", false, allowAll)
	if err != nil || len(listed) != 2 {
		t.Fatalf("expected 2 definitions, got len=%d err=%v", len(listed), err)
	}

	fetched, err := svc.GetDefinition(ctx, created.ID, allowAll)
	if err != nil || fetched.ID != created.ID {
		t.Fatalf("GetDefinition failed: %v", err)
	}

	if err := svc.DeleteDefinition(ctx, created.ID, allowAll); err != nil {
		t.Fatalf("DeleteDefinition failed: %v", err)
	}

	sim, err := svc.Simulate(ctx, "org_default", SimulateInput{
		Prompt:    "contact me at alice@example.com",
		Direction: "input",
		Policy: &domain.GuardrailPolicy{
			EnablePIIDetection: true,
			Mode:               domain.GuardrailModeEnforce,
			PIIAction:          domain.GuardrailActionRedact,
		},
	}, allowAll)
	if err != nil {
		t.Fatalf("Simulate failed: %v", err)
	}
	if !sim.Redacted || sim.Blocked {
		t.Fatalf("expected redacted non-blocked result, got %+v", sim)
	}
}

func TestStreamSessionRedactsAndFlushes(t *testing.T) {
	ctx := context.Background()
	store := newMemoryGuardrailAdminStore()
	store.policies["org_1"] = &domain.GuardrailPolicy{
		OrgID:              "org_1",
		EnablePIIDetection: true,
		RedactOutputPII:    true,
		Mode:               domain.GuardrailModeEnforce,
		PIIAction:          domain.GuardrailActionRedact,
	}
	engine := NewEngine(store)
	pipeline := NewPipeline(engine, store)

	ss, err := NewStreamSession(ctx, engine, pipeline, PipelineRequestContext{OrgID: "org_1"}, nil)
	if err != nil {
		t.Fatalf("NewStreamSession failed: %v", err)
	}
	part1, err := ss.ProcessText(ctx, "Email: alice@")
	if err != nil {
		t.Fatalf("ProcessText part1 failed: %v", err)
	}
	part2, err := ss.ProcessText(ctx, "example.com done")
	if err != nil {
		t.Fatalf("ProcessText part2 failed: %v", err)
	}
	tail, err := ss.Flush(ctx, nil)
	if err != nil {
		t.Fatalf("Flush failed: %v", err)
	}
	combined := part1 + part2 + tail
	if !ss.Redacted() || combined == "Email: alice@example.com done" {
		t.Fatalf("expected PII redaction in streamed output, got %q (redacted=%v)", combined, ss.Redacted())
	}
}
