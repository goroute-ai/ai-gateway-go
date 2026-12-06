package controlplane_test

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/goroute-ai/ai-gateway-go/internal/controlplane"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

type fakeOrgStore struct {
	orgs map[string]*domain.Organization
	pols map[string]*domain.GuardrailPolicy
}

func (f *fakeOrgStore) CreateOrganization(_ context.Context, org *domain.Organization) error {
	if f.orgs == nil {
		f.orgs = map[string]*domain.Organization{}
	}
	if _, exists := f.orgs[org.Slug]; exists {
		return storage.ErrConflict
	}
	org.ID = "org-" + org.Slug
	f.orgs[org.Slug] = org
	return nil
}
func (f *fakeOrgStore) GetOrganization(_ context.Context, id string) (*domain.Organization, error) {
	for _, o := range f.orgs {
		if o.ID == id {
			return o, nil
		}
	}
	return nil, storage.ErrNotFound
}
func (f *fakeOrgStore) ListOrganizations(_ context.Context) ([]*domain.Organization, error) {
	out := make([]*domain.Organization, 0, len(f.orgs))
	for _, o := range f.orgs {
		out = append(out, o)
	}
	return out, nil
}
func (f *fakeOrgStore) GetOrgProviderSubscriptions(_ context.Context, _ string) ([]*domain.OrgProviderSubscription, error) {
	return nil, nil
}
func (f *fakeOrgStore) SetOrgProviderSubscription(_ context.Context, _ *domain.OrgProviderSubscription) error {
	return nil
}
func (f *fakeOrgStore) GetOrgModelPolicies(_ context.Context, _ string) ([]*domain.OrgModelPolicy, error) {
	return nil, nil
}
func (f *fakeOrgStore) SetOrgModelPolicy(_ context.Context, _ *domain.OrgModelPolicy) error {
	return nil
}
func (f *fakeOrgStore) GetGuardrailPolicy(_ context.Context, orgID string) (*domain.GuardrailPolicy, error) {
	return f.pols[orgID], nil
}
func (f *fakeOrgStore) SetGuardrailPolicy(_ context.Context, pol *domain.GuardrailPolicy) error {
	if f.pols == nil {
		f.pols = map[string]*domain.GuardrailPolicy{}
	}
	f.pols[pol.OrgID] = pol
	return nil
}

func TestOrgServiceCreateValidationAndConflict(t *testing.T) {
	store := &fakeOrgStore{}
	svc := controlplane.NewOrgService(controlplane.OrgServiceDeps{Store: store})

	if _, err := svc.CreateOrg(context.Background(), &domain.Organization{Slug: "bad", SoftBudgetMicros: -1}); err == nil {
		t.Fatal("expected error for negative soft_budget_micros")
	}
	if _, err := svc.CreateOrg(context.Background(), &domain.Organization{Slug: "bad", ThrottleOnBudgetExceeded: true}); err == nil {
		t.Fatal("expected error for throttle_on_budget_exceeded without RPM/TPM")
	}
	created, err := svc.CreateOrg(context.Background(), &domain.Organization{Name: "Acme", Slug: "acme"})
	if err != nil {
		t.Fatalf("CreateOrg failed: %v", err)
	}
	if !created.IsActive || created.BudgetResetPeriod != domain.BudgetResetMonthly {
		t.Fatalf("unexpected defaults: active=%v period=%q", created.IsActive, created.BudgetResetPeriod)
	}
	_, err = svc.CreateOrg(context.Background(), &domain.Organization{Name: "Acme2", Slug: "acme"})
	if err == nil {
		t.Fatal("expected conflict error on duplicate slug")
	}
	gwErr, ok := errors.AsType[*domain.GatewayError](err)
	if !ok || gwErr.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 GatewayError, got %#v", err)
	}
}

func TestAnalyticsSummarizeSpendEventsForTeam(t *testing.T) {
	events := []domain.SpendEvent{
		{
			TeamID:        "team-a",
			Provider:      domain.ProviderOpenAI,
			ResolvedModel: "openai/gpt-4o-mini",
			CostMicros:    250_000,
			Usage:         domain.TokenUsage{TotalTokens: 100},
		},
		{
			TeamID:        "team-b",
			Provider:      domain.ProviderOpenAI,
			ResolvedModel: "openai/gpt-4o-mini",
			CostMicros:    500_000,
			Usage:         domain.TokenUsage{TotalTokens: 200},
		},
		{
			TeamID:        "team-a",
			Provider:      domain.ProviderAnthropic,
			ResolvedModel: "anthropic/claude-haiku",
			CostMicros:    750_000,
			Usage:         domain.TokenUsage{TotalTokens: 300},
		},
	}
	sum := controlplane.SummarizeSpendEventsForTeam(events, "team-a")
	if sum.TotalRequests != 2 || sum.TotalTokens != 400 || sum.TotalCostMicros != 1_000_000 {
		t.Fatalf("unexpected team summary: %+v", sum)
	}
}
