package router

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

type countingRoutingRepository struct {
	storage.Repository

	mu           sync.Mutex
	groupByAlias int
	groupByID    int
	listGroups   int
	deployments  int
}

func (c *countingRoutingRepository) reset() {
	c.mu.Lock()
	c.groupByAlias = 0
	c.groupByID = 0
	c.listGroups = 0
	c.deployments = 0
	c.mu.Unlock()
}

func (c *countingRoutingRepository) counts() (groupByAlias, groupByID, listGroups, deployments int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.groupByAlias, c.groupByID, c.listGroups, c.deployments
}

func (c *countingRoutingRepository) GetModelGroupByAlias(ctx context.Context, orgID, alias string) (*domain.ModelGroup, error) {
	c.mu.Lock()
	c.groupByAlias++
	c.mu.Unlock()
	return c.Repository.GetModelGroupByAlias(ctx, orgID, alias)
}

func (c *countingRoutingRepository) GetModelGroupByID(ctx context.Context, id string) (*domain.ModelGroup, error) {
	c.mu.Lock()
	c.groupByID++
	c.mu.Unlock()
	return c.Repository.GetModelGroupByID(ctx, id)
}

func (c *countingRoutingRepository) ListModelGroups(ctx context.Context, orgID string) ([]*domain.ModelGroup, error) {
	c.mu.Lock()
	c.listGroups++
	c.mu.Unlock()
	return c.Repository.ListModelGroups(ctx, orgID)
}

func (c *countingRoutingRepository) ListDeploymentsByGroup(ctx context.Context, groupID string) ([]*domain.Deployment, error) {
	c.mu.Lock()
	c.deployments++
	c.mu.Unlock()
	return c.Repository.ListDeploymentsByGroup(ctx, groupID)
}

const routingSnapshotTestSchema = "routing_snapshot_ha"

func routingSnapshotTestDSN() string {
	dsn := os.Getenv("GATEWAY_POSTGRES_DSN")
	if dsn == "" {
		dsn = "postgres://gateway:gateway@localhost:15432/aigateway_test?sslmode=disable"
	}
	separator := "?"
	if strings.Contains(dsn, "?") {
		separator = "&"
	}
	return dsn + separator + "search_path=" + routingSnapshotTestSchema
}

func requireLivePostgres(t *testing.T, ctx context.Context) {
	t.Helper()
	pool, err := storage.NewPostgresPool(ctx, routingSnapshotTestDSN())
	if err != nil {
		if os.Getenv("GATEWAY_REQUIRE_LIVE_DEPS") == "1" {
			t.Fatalf("PostgreSQL is required: %v", err)
		}
		t.Skipf("skipping live PostgreSQL routing snapshot test: %v", err)
	}
	pool.Close()
}

type routingSnapshotHAFixture struct {
	repoA      *storage.PostgresRepository
	countingB  *countingRoutingRepository
	org        *domain.Organization
	credential *domain.ProviderCredential
	group      *domain.ModelGroup
	dep        *domain.Deployment
}

func setupRoutingSnapshotHAFixture(t *testing.T, ctx context.Context) routingSnapshotHAFixture {
	t.Helper()
	poolA, err := storage.NewPostgresPool(ctx, routingSnapshotTestDSN())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(poolA.Close)
	poolB, err := storage.NewPostgresPool(ctx, routingSnapshotTestDSN())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(poolB.Close)
	if _, err := poolA.Exec(ctx, `DROP SCHEMA IF EXISTS `+routingSnapshotTestSchema+` CASCADE; CREATE SCHEMA `+routingSnapshotTestSchema); err != nil {
		t.Fatal(err)
	}
	if err := storage.RunMigrationsDir(ctx, poolA, filepath.Join("..", "..", "migrations")); err != nil {
		t.Fatal(err)
	}
	repoA, err := storage.NewPostgresRepository(ctx, poolA)
	if err != nil {
		t.Fatal(err)
	}
	repoB, err := storage.NewPostgresRepository(ctx, poolB)
	if err != nil {
		t.Fatal(err)
	}
	org := &domain.Organization{Name: "Snapshot HA", Slug: "snapshot-ha", IsActive: true}
	if err := repoA.CreateOrganization(ctx, org); err != nil {
		t.Fatal(err)
	}
	models, err := repoA.ListGlobalModels(ctx)
	if err != nil || len(models) == 0 {
		t.Fatalf("list global models: %v (count=%d)", err, len(models))
	}
	credential := &domain.ProviderCredential{
		OrgID:    org.ID,
		Provider: models[0].Provider,
		Name:     "ha-credential",
		IsActive: true,
	}
	if err := repoA.CreateProviderCredential(ctx, credential); err != nil {
		t.Fatal(err)
	}
	group := &domain.ModelGroup{
		OrgID:           org.ID,
		Alias:           "ha-group",
		RoutingStrategy: domain.StrategyLeastBusy,
		IsActive:        true,
	}
	if err := repoA.CreateModelGroup(ctx, group); err != nil {
		t.Fatal(err)
	}
	dep := &domain.Deployment{
		ModelGroupID:   group.ID,
		GlobalModelID:  models[0].ID,
		CredentialID:   credential.ID,
		DeploymentName: "ha-deployment",
		Status:         domain.DeploymentStatusActive,
	}
	if err := repoA.CreateDeployment(ctx, dep); err != nil {
		t.Fatal(err)
	}
	return routingSnapshotHAFixture{
		repoA:      repoA,
		countingB:  &countingRoutingRepository{Repository: repoB},
		org:        org,
		credential: credential,
		group:      group,
		dep:        dep,
	}
}

func assertWarmSnapshotNoSQL(t *testing.T, ctx context.Context, routerB *IntelligentRouter, fx *routingSnapshotHAFixture) {
	t.Helper()
	if _, err := routerB.getModelGroupByAlias(ctx, fx.org.ID, fx.group.Alias); err != nil {
		t.Fatal(err)
	}
	warmDeployments, err := routerB.listDeploymentsForGroup(ctx, fx.group.ID)
	if err != nil || len(warmDeployments) != 1 {
		t.Fatalf("warm deployments = %d, err=%v", len(warmDeployments), err)
	}

	fx.countingB.reset()
	if _, err := routerB.getModelGroupByAlias(ctx, fx.org.ID, fx.group.Alias); err != nil {
		t.Fatal(err)
	}
	if _, err := routerB.listDeploymentsForGroup(ctx, fx.group.ID); err != nil {
		t.Fatal(err)
	}
	if alias, byID, groups, deployments := fx.countingB.counts(); alias != 0 || byID != 0 || groups != 0 || deployments != 0 {
		t.Fatalf("warm snapshot issued SQL: alias=%d id=%d groups=%d deployments=%d", alias, byID, groups, deployments)
	}
}

func assertInvalidationConvergence(t *testing.T, ctx context.Context, routerB *IntelligentRouter, fx *routingSnapshotHAFixture) {
	t.Helper()
	// Mutate on node A: rotate the credential and disable the deployment.
	rotated := *fx.credential
	rotated.KeyVersion = fx.credential.KeyVersion + 1
	rotated.EncryptedAPIKey = []byte("re-encrypted")
	if err := fx.repoA.UpdateProviderCredential(ctx, &rotated); err != nil {
		t.Fatal(err)
	}
	updated := *fx.dep
	updated.Status = domain.DeploymentStatusDisabled
	if err := fx.repoA.UpdateDeployment(ctx, &updated); err != nil {
		t.Fatal(err)
	}
	// The auth invalidation listener delivers this to every replica; applying
	// it here simulates that cross-replica signal on node B.
	routerB.InvalidateCache(storage.InvalidationEvent{EntityType: "credential", EntityID: fx.credential.ID, OrgID: fx.org.ID})
	converged, err := routerB.listDeploymentsForGroup(ctx, fx.group.ID)
	if err != nil || len(converged) != 1 {
		t.Fatalf("converged deployments = %d, err=%v", len(converged), err)
	}
	if converged[0].Status != domain.DeploymentStatusDisabled {
		t.Fatalf("node B deployment status = %q, want inactive", converged[0].Status)
	}
	if converged[0].Credential == nil || converged[0].Credential.KeyVersion != rotated.KeyVersion {
		t.Fatalf("node B credential version = %+v, want %d", converged[0].Credential, rotated.KeyVersion)
	}
}

// TestRoutingSnapshotHAConvergesAcrossIndependentPools verifies that two
// independent routers backed by separate pgx pools serve a warm snapshot
// without repeated SQL and converge immediately when the cross-replica
// invalidation event is applied.
func TestRoutingSnapshotHAConvergesAcrossIndependentPools(t *testing.T) {
	if os.Getenv("GATEWAY_ROUTING_SNAPSHOT_LIVE") != "1" {
		t.Skip("set GATEWAY_ROUTING_SNAPSHOT_LIVE=1 to run the live two-pool routing snapshot coherence test")
	}
	ctx := t.Context()
	requireLivePostgres(t, ctx)
	fx := setupRoutingSnapshotHAFixture(t, ctx)

	cfg := config.RouterConfig{RoutingSnapshotTTL: time.Minute}
	routerA := NewIntelligentRouter(fx.repoA, cfg)
	routerB := NewIntelligentRouter(fx.countingB, cfg)

	assertWarmSnapshotNoSQL(t, ctx, routerB, &fx)
	assertInvalidationConvergence(t, ctx, routerB, &fx)

	// Deleting the deployment on node A must be observed immediately after the
	// invalidation signal, never served from the warm snapshot.
	if err := fx.repoA.DeleteDeployment(ctx, fx.dep.ID); err != nil {
		t.Fatal(err)
	}
	routerB.InvalidateCache(storage.InvalidationEvent{EntityType: "deployment", EntityID: fx.dep.ID, OrgID: fx.org.ID})
	afterDelete, err := routerB.listDeploymentsForGroup(ctx, fx.group.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(afterDelete) != 0 {
		t.Fatalf("node B served %d deployments after delete: %+v", len(afterDelete), afterDelete)
	}

	// Sanity: node A (with its own snapshot) still resolves the group.
	if _, err := routerA.getModelGroupByAlias(ctx, fx.org.ID, fx.group.Alias); err != nil {
		t.Fatal(err)
	}
}
