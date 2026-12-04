package server

import (
	"context"
	"testing"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

func TestQuotaPolicyMatchesCanonicalModelBehindAlias(t *testing.T) {
	ctx := context.Background()
	repo := storage.NewMemoryRepository()
	orgID := "org-alias-quota"
	if err := repo.CreateOrganization(ctx, &domain.Organization{ID: orgID, Name: "Alias Org", Slug: "alias-org", IsActive: true}); err != nil {
		t.Fatalf("create org: %v", err)
	}
	gm := &domain.GlobalModel{
		ID:                "openai/gpt-4o-mini",
		Provider:          domain.ProviderOpenAI,
		ModelName:         "gpt-4o-mini",
		DisplayName:       "GPT-4o mini",
		SupportsInference: true,
		LifecycleStatus:   domain.ModelStatusActive,
		PricingStatus:     domain.PricingStatusVerified,
	}
	if err := repo.UpsertGlobalModel(ctx, gm); err != nil {
		t.Fatalf("upsert model: %v", err)
	}
	mg := &domain.ModelGroup{ID: "mg-prod-chat", OrgID: orgID, Alias: "prod-chat", IsActive: true}
	if err := repo.CreateModelGroup(ctx, mg); err != nil {
		t.Fatalf("create model group: %v", err)
	}
	dep := &domain.Deployment{
		ID:             "dep-prod-chat",
		ModelGroupID:   mg.ID,
		GlobalModelID:  gm.ID,
		DeploymentName: "prod-chat-1",
		Status:         domain.DeploymentStatusActive,
		GlobalModel:    gm,
	}
	if err := repo.CreateDeployment(ctx, dep); err != nil {
		t.Fatalf("create deployment: %v", err)
	}
	policy := &domain.QuotaPolicy{
		ID:           "qp-canonical",
		OrgID:        orgID,
		ScopeType:    domain.QuotaScopeModelPerKey,
		ScopeID:      "vk-alias",
		ModelPattern: "gpt-4o-mini",
		RPMLimit:     7,
		IsActive:     true,
		CreatedAt:    time.Now().UTC(),
		UpdatedAt:    time.Now().UTC(),
	}
	if err := repo.UpsertQuotaPolicy(ctx, policy); err != nil {
		t.Fatalf("upsert quota policy: %v", err)
	}

	s := &GatewayServer{repo: repo, cfg: config.Default()}
	id := &domain.IdentityContext{OrgID: orgID, VirtualKeyID: "vk-alias"}
	descs, err := s.buildExtendedQuotaDescriptors(ctx, id, "prod-chat", time.Now().UTC())
	if err != nil {
		t.Fatalf("build descriptors: %v", err)
	}
	found := false
	for _, d := range descs {
		if d.ScopeType == domain.QuotaScopeModelPerKey && d.RPMLimit == 7 {
			found = true
		}
	}
	if !found {
		t.Fatalf("model-scoped quota for canonical model was not applied through alias: %+v", descs)
	}
}
