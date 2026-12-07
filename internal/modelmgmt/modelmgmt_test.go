package modelmgmt_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/adapter"
	"github.com/goroute-ai/ai-gateway-go/internal/adapter/openai"
	"github.com/goroute-ai/ai-gateway-go/internal/auth"
	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/modelmgmt"
	"github.com/goroute-ai/ai-gateway-go/internal/security/network"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

func TestFourLayerModelIsolationAndAutomatedDiscovery(t *testing.T) {
	ctx := context.Background()
	repo := storage.NewMemoryRepository()
	svc := modelmgmt.NewService(repo)

	orgA := &domain.Organization{Name: "Org A", Slug: "org-a", IsActive: true}
	orgB := &domain.Organization{Name: "Org B", Slug: "org-b", IsActive: true}
	_ = repo.CreateOrganization(ctx, orgA)
	_ = repo.CreateOrganization(ctx, orgB)

	// Org A subscribes ONLY to OpenAI; Org B subscribes ONLY to Groq
	_ = repo.SetOrgProviderSubscription(ctx, &domain.OrgProviderSubscription{
		OrgID: orgA.ID, Provider: domain.ProviderOpenAI, IsEnabled: true,
	})
	_ = repo.SetOrgProviderSubscription(ctx, &domain.OrgProviderSubscription{
		OrgID: orgB.ID, Provider: domain.ProviderGroq, IsEnabled: true,
	})

	// Verify Org A only sees OpenAI models
	listA, err := svc.ListVisibleModelsForIdentity(ctx, &domain.IdentityContext{OrgID: orgA.ID})
	if err != nil || len(listA.Data) == 0 {
		t.Fatalf("list models for Org A failed: %v", err)
	}
	for _, m := range listA.Data {
		if m.Provider != string(domain.ProviderOpenAI) {
			t.Fatalf("Org A should only see OpenAI models, got %s (%s)", m.ID, m.Provider)
		}
	}

	// Verify Org B only sees Groq models
	listB, err := svc.ListVisibleModelsForIdentity(ctx, &domain.IdentityContext{OrgID: orgB.ID})
	if err != nil || len(listB.Data) == 0 {
		t.Fatalf("list models for Org B failed: %v", err)
	}
	for _, m := range listB.Data {
		if m.Provider != string(domain.ProviderGroq) {
			t.Fatalf("Org B should only see Groq models, got %s (%s)", m.ID, m.Provider)
		}
	}

	// Test Automated Model Discovery Worker discovering a brand-new frontier model ("gpt-5-preview")
	mockOAI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"object":"list","data":[{"id":"gpt-5-preview","object":"model","created":1750000000,"owned_by":"openai"}]}`)
	}))
	defer mockOAI.Close()

	vault, _ := auth.NewVault("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	cred := &domain.ProviderCredential{
		OrgID:    orgA.ID,
		Provider: domain.ProviderOpenAI,
		Name:     "openai-discovery",
		BaseURL:  mockOAI.URL,
		IsActive: true,
	}
	_ = vault.EncryptCredential(cred, "sk-test-123")
	_ = repo.CreateProviderCredential(ctx, cred)

	pol, err := network.NewPolicy(config.OutboundSSRFConfig{AllowPrivateNetworks: true, AllowInsecureHTTP: true})
	if err != nil {
		t.Fatalf("network.NewPolicy: %v", err)
	}
	oaiAdp := openai.NewAdapter(mockOAI.Client())
	oaiAdp.SetSSRFPolicy(pol)
	reg := adapter.NewRegistry()
	reg.Register(oaiAdp)

	worker := modelmgmt.NewDiscoveryWorker(repo, reg, vault, nil, time.Hour, true)
	report, err := worker.SyncNow(ctx)
	if err != nil {
		t.Fatalf("discovery sync failed: %v", err)
	}
	if len(report.NewModels) != 1 || report.NewModels[0] != "openai/gpt-5-preview" {
		t.Fatalf("expected openai/gpt-5-preview to be newly discovered, got %+v", report)
	}

	// Org B still must NOT see openai/gpt-5-preview because Org B is not subscribed to OpenAI!
	listBAfter, _ := svc.ListVisibleModelsForIdentity(ctx, &domain.IdentityContext{OrgID: orgB.ID})
	for _, m := range listBAfter.Data {
		if m.ID == "gpt-5-preview" {
			t.Fatalf("Org B leaked unsubscribed model gpt-5-preview")
		}
	}
}

func TestEnrichDiscoveredModel_DoesNotAssumeLegacyCompletion(t *testing.T) {
	gm := modelmgmt.EnrichDiscoveredModel(domain.DiscoveredModel{
		Provider:    domain.ProviderAnthropic,
		ModelName:   "newly-listed-claude-model",
		DisplayName: "Newly Listed Claude Model",
	}, true)
	if !gm.SupportsOperation(domain.OperationChat) {
		t.Fatal("expected discovered inference model to support chat")
	}
	if gm.SupportsOperation(domain.OperationCompletion) {
		t.Fatal("model discovery must not imply legacy /completions support")
	}
}

type failingModelMgmtRepo struct {
	storage.Repository
	subsErr error
	polsErr error
}

func (r *failingModelMgmtRepo) GetOrgProviderSubscriptions(ctx context.Context, orgID string) ([]*domain.OrgProviderSubscription, error) {
	if r.subsErr != nil {
		return nil, r.subsErr
	}
	return r.Repository.GetOrgProviderSubscriptions(ctx, orgID)
}

func (r *failingModelMgmtRepo) GetOrgModelPolicies(ctx context.Context, orgID string) ([]*domain.OrgModelPolicy, error) {
	if r.polsErr != nil {
		return nil, r.polsErr
	}
	return r.Repository.GetOrgModelPolicies(ctx, orgID)
}

func TestListVisibleModelsForIdentity_FailsClosedOnRepoErrors(t *testing.T) {
	ctx := context.Background()
	base := storage.NewMemoryRepository()

	t.Run("provider subscriptions error", func(t *testing.T) {
		wantErr := errors.New("subs db unavailable")
		svc := modelmgmt.NewService(&failingModelMgmtRepo{Repository: base, subsErr: wantErr})
		list, err := svc.ListVisibleModelsForIdentity(ctx, &domain.IdentityContext{OrgID: "org-1"})
		if !errors.Is(err, wantErr) {
			t.Fatalf("expected error %v, got %v", wantErr, err)
		}
		if list != nil {
			t.Fatalf("expected nil model list on error, got %+v", list)
		}
	})

	t.Run("model policies error", func(t *testing.T) {
		wantErr := errors.New("policies db unavailable")
		svc := modelmgmt.NewService(&failingModelMgmtRepo{Repository: base, polsErr: wantErr})
		list, err := svc.ListVisibleModelsForIdentity(ctx, &domain.IdentityContext{OrgID: "org-1"})
		if !errors.Is(err, wantErr) {
			t.Fatalf("expected error %v, got %v", wantErr, err)
		}
		if list != nil {
			t.Fatalf("expected nil model list on error, got %+v", list)
		}
	})
}

type stubModelMgmtStore struct {
	globalModels []*domain.GlobalModel
	subs         []*domain.OrgProviderSubscription
	policies     []*domain.OrgModelPolicy
	groups       []*domain.ModelGroup
	deployments  map[string][]*domain.Deployment
}

func (s *stubModelMgmtStore) GetGlobalModel(_ context.Context, id string) (*domain.GlobalModel, error) {
	for _, gm := range s.globalModels {
		if gm != nil && gm.ID == id {
			return gm, nil
		}
	}
	return nil, storage.ErrNotFound
}

func (s *stubModelMgmtStore) ListGlobalModels(_ context.Context) ([]*domain.GlobalModel, error) {
	return s.globalModels, nil
}

func (s *stubModelMgmtStore) GetOrgProviderSubscriptions(_ context.Context, _ string) ([]*domain.OrgProviderSubscription, error) {
	return s.subs, nil
}

func (s *stubModelMgmtStore) GetOrgModelPolicies(_ context.Context, _ string) ([]*domain.OrgModelPolicy, error) {
	return s.policies, nil
}

func (s *stubModelMgmtStore) ListModelGroups(_ context.Context, _ string) ([]*domain.ModelGroup, error) {
	return s.groups, nil
}

func (s *stubModelMgmtStore) ListDeploymentsByGroup(_ context.Context, groupID string) ([]*domain.Deployment, error) {
	return s.deployments[groupID], nil
}

func TestListVisibleModelsForIdentity_CreatedTimestamps(t *testing.T) {
	t.Parallel()

	knownDiscovered := time.Date(2026, 4, 1, 10, 0, 0, 0, time.UTC)
	knownGroupCreated := time.Date(2026, 5, 12, 15, 30, 0, 0, time.UTC)

	tests := []struct {
		name              string
		globalDiscovered  time.Time
		groupCreated      time.Time
		wantGlobalCreated int64
		wantGroupCreated  int64
	}{
		{
			name:              "non-zero timestamps produce positive unix epochs",
			globalDiscovered:  knownDiscovered,
			groupCreated:      knownGroupCreated,
			wantGlobalCreated: knownDiscovered.Unix(),
			wantGroupCreated:  knownGroupCreated.Unix(),
		},
		{
			name:              "zero timestamps serialize as zero never negative",
			globalDiscovered:  time.Time{},
			groupCreated:      time.Time{},
			wantGlobalCreated: 0,
			wantGroupCreated:  0,
		},
		{
			name:              "mixed non-zero global and zero group timestamp",
			globalDiscovered:  knownDiscovered,
			groupCreated:      time.Time{},
			wantGlobalCreated: knownDiscovered.Unix(),
			wantGroupCreated:  0,
		},
		{
			name:              "mixed zero global and non-zero group timestamp",
			globalDiscovered:  time.Time{},
			groupCreated:      knownGroupCreated,
			wantGlobalCreated: 0,
			wantGroupCreated:  knownGroupCreated.Unix(),
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			gm := &domain.GlobalModel{
				ID:              "openai/gpt-4.1",
				Provider:        domain.ProviderOpenAI,
				ModelName:       "gpt-4.1",
				DisplayName:     "GPT-4.1",
				LifecycleStatus: domain.ModelStatusActive,
				DiscoveredAt:    tc.globalDiscovered,
			}
			mg := &domain.ModelGroup{
				ID:        "mg-1",
				OrgID:     "org-1",
				Alias:     "chat-fast",
				IsActive:  true,
				CreatedAt: tc.groupCreated,
			}
			store := &stubModelMgmtStore{
				globalModels: []*domain.GlobalModel{gm},
				subs: []*domain.OrgProviderSubscription{
					{OrgID: "org-1", Provider: domain.ProviderOpenAI, IsEnabled: true},
				},
				groups: []*domain.ModelGroup{mg},
				deployments: map[string][]*domain.Deployment{
					mg.ID: {
						{
							ID:            "dep-1",
							ModelGroupID:  mg.ID,
							GlobalModelID: gm.ID,
							GlobalModel:   gm,
							Status:        domain.DeploymentStatusActive,
						},
					},
				},
			}

			svc := modelmgmt.NewService(store)
			list, err := svc.ListVisibleModelsForIdentity(t.Context(), &domain.IdentityContext{OrgID: "org-1"})
			if err != nil {
				t.Fatalf("ListVisibleModelsForIdentity: %v", err)
			}
			if list == nil || len(list.Data) != 2 {
				t.Fatalf("expected 2 model cards, got %+v", list)
			}

			gotByID := make(map[string]int64, len(list.Data))
			for _, card := range list.Data {
				if card.Created < 0 {
					t.Errorf("card %q has negative Created timestamp %d", card.ID, card.Created)
				}
				gotByID[card.ID] = card.Created
			}

			if got := gotByID["gpt-4.1"]; got != tc.wantGlobalCreated {
				t.Errorf("GlobalModel Created = %d, want %d", got, tc.wantGlobalCreated)
			}
			if got := gotByID["chat-fast"]; got != tc.wantGroupCreated {
				t.Errorf("ModelGroup Created = %d, want %d", got, tc.wantGroupCreated)
			}
		})
	}
}
