package e2e_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/router"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
	"github.com/jackc/pgx/v5/pgxpool"
)

type benchmarkRoutingRepo struct {
	storage.Repository
	groupByAlias atomic.Int64
	listGroups   atomic.Int64
	deployments  atomic.Int64
}

func (r *benchmarkRoutingRepo) GetModelGroupByAlias(ctx context.Context, orgID, alias string) (*domain.ModelGroup, error) {
	r.groupByAlias.Add(1)
	return r.Repository.GetModelGroupByAlias(ctx, orgID, alias)
}

func (r *benchmarkRoutingRepo) ListModelGroups(ctx context.Context, orgID string) ([]*domain.ModelGroup, error) {
	r.listGroups.Add(1)
	return r.Repository.ListModelGroups(ctx, orgID)
}

func (r *benchmarkRoutingRepo) ListDeploymentsByGroup(ctx context.Context, groupID string) ([]*domain.Deployment, error) {
	r.deployments.Add(1)
	return r.Repository.ListDeploymentsByGroup(ctx, groupID)
}

func setupRoutingBenchmarkFixture(t *testing.T, ctx context.Context) (*pgxpool.Pool, *storage.PostgresRepository, *domain.Organization, []*domain.ModelGroup) {
	t.Helper()
	pgDSN := getEnvOrDefault("GATEWAY_POSTGRES_DSN", "postgres://gateway:gateway@localhost:5432/aigateway?sslmode=disable")
	redisAddr := getEnvOrDefault("GATEWAY_REDIS_ADDR", "localhost:6379")

	pool, err := storage.NewPostgresPool(ctx, pgDSN)
	if err != nil {
		t.Skipf("live PostgreSQL unavailable: %v", err)
	}
	t.Cleanup(pool.Close)
	redisFabric := storage.NewRedisFabric(redisAddr, "", 0)
	if redisFabric.Client() == nil {
		t.Skip("live Redis is required for the routing benchmark")
	}
	t.Cleanup(func() { _ = redisFabric.Client().Close() })
	if err := redisFabric.Ping(ctx); err != nil {
		t.Skipf("live Redis unavailable: %v", err)
	}

	if _, err := pool.Exec(ctx, `DROP SCHEMA public CASCADE; CREATE SCHEMA public;`); err != nil {
		t.Fatalf("reset benchmark schema: %v", err)
	}
	if err := storage.RunMigrationsDir(ctx, pool, filepath.Join("..", "..", "migrations")); err != nil {
		t.Fatalf("apply benchmark migrations: %v", err)
	}
	repo, err := storage.NewPostgresRepository(ctx, pool)
	if err != nil {
		t.Fatal(err)
	}
	org := &domain.Organization{Name: "Benchmark", Slug: "benchmark", IsActive: true}
	if err := repo.CreateOrganization(ctx, org); err != nil {
		t.Fatal(err)
	}
	models, err := repo.ListGlobalModels(ctx)
	if err != nil || len(models) == 0 {
		t.Fatalf("list global models: %v (count=%d)", err, len(models))
	}
	credential := &domain.ProviderCredential{
		OrgID:    org.ID,
		Provider: models[0].Provider,
		Name:     "benchmark",
		IsActive: true,
	}
	if err := repo.CreateProviderCredential(ctx, credential); err != nil {
		t.Fatal(err)
	}
	groups := make([]*domain.ModelGroup, 0, 2)
	for i := range 2 {
		group := &domain.ModelGroup{
			OrgID:           org.ID,
			Alias:           fmt.Sprintf("benchmark-%d", i),
			RoutingStrategy: domain.StrategyLeastBusy,
			IsActive:        true,
		}
		if err := repo.CreateModelGroup(ctx, group); err != nil {
			t.Fatal(err)
		}
		deployment := &domain.Deployment{
			ModelGroupID:   group.ID,
			GlobalModelID:  models[0].ID,
			CredentialID:   credential.ID,
			DeploymentName: fmt.Sprintf("benchmark-%d", i),
			Status:         domain.DeploymentStatusActive,
		}
		if err := repo.CreateDeployment(ctx, deployment); err != nil {
			t.Fatal(err)
		}
		groups = append(groups, group)
	}
	return pool, repo, org, groups
}

// TestRoutingBenchmarkLive measures warm-snapshot routing latency and SQL
// calls per hop against real PostgreSQL and Redis. It is opt-in because it
// requires live services and partner-owned fixed ports:
//
//	GATEWAY_BENCHMARK_LIVE=1 go test -v -race -count=1 -run TestRoutingBenchmarkLive ./tests/e2e/...
//
// It reports (rather than asserts) measured figures so issue #261 can reconcile
// docs/ARCHITECTURE.md with production behavior.
func TestRoutingBenchmarkLive(t *testing.T) {
	if os.Getenv("GATEWAY_BENCHMARK_LIVE") != "1" {
		t.Skip("set GATEWAY_BENCHMARK_LIVE=1 to run the live PostgreSQL + Redis routing benchmark")
	}
	ctx := t.Context()
	pool, repo, org, groups := setupRoutingBenchmarkFixture(t, ctx)

	counting := &benchmarkRoutingRepo{Repository: repo}
	intelligent := router.NewIntelligentRouter(counting, config.RouterConfig{RoutingSnapshotTTL: 10 * time.Second})

	var baselineCalls int64
	coldRouter := router.NewIntelligentRouter(counting, config.RouterConfig{RoutingSnapshotTTL: 10 * time.Second})
	beforeSQL := benchmarkPostgresCalls(ctx, pool)
	for _, group := range groups {
		if _, err := coldRouter.ResolveGroup(ctx, org.ID, &domain.CanonicalChatRequest{Model: group.Alias}); err != nil {
			t.Fatalf("cold resolve %s: %v", group.Alias, err)
		}
	}
	afterSQL := benchmarkPostgresCalls(ctx, pool)
	if beforeSQL >= 0 && afterSQL >= beforeSQL {
		baselineCalls = afterSQL - beforeSQL
	}
	coldQueries := counting.groupByAlias.Load() + counting.listGroups.Load() + counting.deployments.Load()
	counting.groupByAlias.Store(0)
	counting.listGroups.Store(0)
	counting.deployments.Store(0)

	for range 50 {
		for _, group := range groups {
			if _, err := intelligent.ResolveGroup(ctx, org.ID, &domain.CanonicalChatRequest{Model: group.Alias}); err != nil {
				t.Fatalf("warm resolve %s: %v", group.Alias, err)
			}
		}
	}

	const workers = 32
	const iterationsPerWorker = 250
	var wg sync.WaitGroup
	var resolveErrors atomic.Int64
	latencies := make(chan time.Duration, workers*iterationsPerWorker)
	start := time.Now()
	for range workers {
		wg.Go(func() {
			for iteration := range iterationsPerWorker {
				group := groups[iteration%len(groups)]
				opStart := time.Now()
				if _, err := intelligent.ResolveGroup(ctx, org.ID, &domain.CanonicalChatRequest{Model: group.Alias}); err != nil {
					resolveErrors.Add(1)
				}
				latencies <- time.Since(opStart)
			}
		})
	}
	wg.Wait()
	close(latencies)
	elapsed := time.Since(start)

	warmQueries := counting.groupByAlias.Load() + counting.listGroups.Load() + counting.deployments.Load()
	var samples []time.Duration
	for latency := range latencies {
		samples = append(samples, latency)
	}
	slices.Sort(samples)
	var memory runtime.MemStats
	runtime.ReadMemStats(&memory)
	poolStats := pool.Stat()

	t.Logf("routing benchmark: %d ops in %s (%.0f ops/s)", len(samples), elapsed, float64(len(samples))/elapsed.Seconds())
	t.Logf("cold SQL/2-hop=%d measured pg calls=%d; warm SQL/hop=%.4f", coldQueries, baselineCalls, float64(warmQueries)/float64(len(samples)))
	t.Logf("latency p50=%s p95=%s p99=%s p99.9=%s", percentile(samples, 0.50), percentile(samples, 0.95), percentile(samples, 0.99), percentile(samples, 0.999))
	t.Logf("pgxpool acquires=%d wait=%s emptyAcquire=%d; heapAlloc=%dMB goroutines=%d resolveErrors=%d",
		poolStats.AcquireCount(), poolStats.AcquireDuration(), poolStats.EmptyAcquireCount(), memory.HeapAlloc/(1024*1024), runtime.NumGoroutine(), resolveErrors.Load())
}

func percentile(sorted []time.Duration, fraction float64) time.Duration {
	if len(sorted) == 0 {
		return 0
	}
	index := max(0, int(fraction*float64(len(sorted)-1)))
	if index >= len(sorted) {
		index = len(sorted) - 1
	}
	return sorted[index]
}

func benchmarkPostgresCalls(ctx context.Context, pool *pgxpool.Pool) int64 {
	var installed bool
	if err := pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'pg_stat_statements')`).Scan(&installed); err != nil || !installed {
		return -1
	}
	var calls int64
	err := pool.QueryRow(ctx, `
		SELECT COALESCE(SUM(calls), 0)
		FROM pg_stat_statements
		WHERE query ILIKE '%FROM model_groups%' OR query ILIKE '%FROM model_deployments%'
	`).Scan(&calls)
	if err != nil {
		return -1
	}
	return calls
}
