package storage

import (
	"errors"
	"testing"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
)

func TestPostgresRouting_NilPoolFailsClosed(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	repo := &PostgresRepository{}

	cases := []struct {
		name string
		err  error
	}{
		{name: "Ping", err: repo.Ping(ctx)},
		{name: "CreateProviderCredential", err: repo.CreateProviderCredential(ctx, &domain.ProviderCredential{OrgID: "o", Name: "c"})},
		{name: "GetProviderCredential", err: func() error { _, err := repo.GetProviderCredential(ctx, "c"); return err }()},
		{name: "UpdateProviderCredential", err: repo.UpdateProviderCredential(ctx, &domain.ProviderCredential{ID: "c"})},
		{name: "ListProviderCredentials", err: func() error { _, err := repo.ListProviderCredentials(ctx, "o"); return err }()},
		{name: "CreateModelGroup", err: repo.CreateModelGroup(ctx, &domain.ModelGroup{OrgID: "o", Alias: "a"})},
		{name: "GetModelGroupByAlias", err: func() error { _, err := repo.GetModelGroupByAlias(ctx, "o", "a"); return err }()},
		{name: "GetModelGroupByID", err: func() error { _, err := repo.GetModelGroupByID(ctx, "g"); return err }()},
		{name: "ListModelGroups", err: func() error { _, err := repo.ListModelGroups(ctx, "o"); return err }()},
		{name: "UpdateModelGroup", err: repo.UpdateModelGroup(ctx, &domain.ModelGroup{ID: "g"})},
		{name: "DeleteModelGroup", err: repo.DeleteModelGroup(ctx, "g")},
		{name: "CreateDeployment", err: repo.CreateDeployment(ctx, &domain.Deployment{ModelGroupID: "g"})},
		{name: "GetDeployment", err: func() error { _, err := repo.GetDeployment(ctx, "d"); return err }()},
		{name: "UpdateDeployment", err: repo.UpdateDeployment(ctx, &domain.Deployment{ID: "d"})},
		{name: "DeleteDeployment", err: repo.DeleteDeployment(ctx, "d")},
		{name: "ListDeploymentsByGroup", err: func() error { _, err := repo.ListDeploymentsByGroup(ctx, "g"); return err }()},
		{name: "ListAllDeployments", err: func() error { _, err := repo.ListAllDeployments(ctx); return err }()},
		{name: "UpdateDeploymentStatus", err: repo.UpdateDeploymentStatus(ctx, "d", domain.DeploymentStatusCooldown)},
	}

	for _, tc := range cases {
		if !errors.Is(tc.err, errPostgresPoolUninitialized) {
			t.Errorf("%s: got %v, want %v", tc.name, tc.err, errPostgresPoolUninitialized)
		}
	}
}
