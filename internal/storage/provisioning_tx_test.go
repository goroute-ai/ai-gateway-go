package storage

import (
	"context"
	"sync"
	"testing"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
)

func TestProvisionDynamicModelDeploymentConvergesConcurrently(t *testing.T) {
	ctx := context.Background()
	repo := NewMemoryRepository()

	const callers = 20
	var wg sync.WaitGroup
	errs := make(chan error, callers)
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			model := &domain.GlobalModel{
				ID:                "openai/dynamic-test",
				Provider:          domain.ProviderOpenAI,
				ModelName:         "dynamic-test",
				DisplayName:       "dynamic-test",
				LifecycleStatus:   domain.ModelStatusActive,
				SupportsInference: true,
			}
			group := &domain.ModelGroup{
				OrgID:           "org-1",
				Alias:           "dynamic-test",
				RoutingStrategy: domain.StrategyWeightedShuffle,
				IsActive:        true,
			}
			dep := &domain.Deployment{
				GlobalModelID:  "openai/dynamic-test",
				CredentialID:   "cred-1",
				DeploymentName: "dynamic-test-auto",
				Status:         domain.DeploymentStatusActive,
			}
			if _, err := repo.ProvisionDynamicModelDeployment(ctx, model, group, dep); err != nil {
				errs <- err
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("ProvisionDynamicModelDeployment: %v", err)
	}

	groups, err := repo.ListModelGroups(ctx, "org-1")
	if err != nil {
		t.Fatalf("ListModelGroups: %v", err)
	}
	if len(groups) != 1 {
		t.Fatalf("expected exactly one model group, got %d", len(groups))
	}
	deps, err := repo.ListDeploymentsByGroup(ctx, groups[0].ID)
	if err != nil {
		t.Fatalf("ListDeploymentsByGroup: %v", err)
	}
	if len(deps) != 1 {
		t.Fatalf("expected exactly one deployment, got %d", len(deps))
	}
	if deps[0].DeploymentName != "dynamic-test-auto" {
		t.Fatalf("unexpected deployment name %q", deps[0].DeploymentName)
	}
}

func TestProvisionDynamicModelDeploymentReusesExistingGroup(t *testing.T) {
	ctx := context.Background()
	repo := NewMemoryRepository()

	existing := &domain.ModelGroup{
		OrgID:           "org-1",
		Alias:           "shared",
		RoutingStrategy: domain.StrategyWeightedShuffle,
		IsActive:        true,
	}
	if err := repo.CreateModelGroup(ctx, existing); err != nil {
		t.Fatalf("CreateModelGroup: %v", err)
	}

	group := &domain.ModelGroup{
		OrgID:           "org-1",
		Alias:           "shared",
		RoutingStrategy: domain.StrategyWeightedShuffle,
		IsActive:        true,
	}
	dep, err := repo.ProvisionDynamicModelDeployment(ctx, nil, group, &domain.Deployment{
		GlobalModelID:  "openai/shared-model",
		CredentialID:   "cred-1",
		DeploymentName: "shared-model-auto",
	})
	if err != nil {
		t.Fatalf("ProvisionDynamicModelDeployment: %v", err)
	}
	if dep.ModelGroupID != existing.ID {
		t.Fatalf("expected existing group id %q, got %q", existing.ID, dep.ModelGroupID)
	}
	groups, _ := repo.ListModelGroups(ctx, "org-1")
	if len(groups) != 1 {
		t.Fatalf("expected one group, got %d", len(groups))
	}
}
