package storage

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
)

// TestPricingConcurrencySerializesVersionIncrements exercises the global-model
// row lock with mixed UpdateModelPricing and UpdateCatalogueModel writers.
func TestPricingConcurrencySerializesVersionIncrements(t *testing.T) {
	ctx := context.Background()
	pool, err := NewPostgresPool(ctx, livePostgresDSN())
	if err != nil {
		if os.Getenv("GATEWAY_REQUIRE_LIVE_DEPS") == "1" {
			t.Fatalf("GATEWAY_REQUIRE_LIVE_DEPS=1 set, but PostgreSQL unreachable: %v", err)
		}
		t.Skipf("skipping live PostgreSQL pricing concurrency test: %v", err)
	}
	defer pool.Close()

	var schemaReady bool
	if err := pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema = 'public' AND table_name = 'model_pricing_history')`).Scan(&schemaReady); err != nil {
		t.Fatalf("check schema readiness: %v", err)
	}
	if !schemaReady {
		if err := RunMigrationsDir(ctx, pool, filepath.Join("..", "..", "migrations")); err != nil {
			t.Fatalf("run migrations: %v", err)
		}
	}
	repo, err := NewPostgresRepository(ctx, pool)
	if err != nil {
		t.Fatalf("new repository: %v", err)
	}
	modelID := "openai/pricing-concurrency-live"
	if _, err := pool.Exec(ctx, `DELETE FROM global_models WHERE id = $1`, modelID); err != nil {
		t.Fatalf("delete stale model: %v", err)
	}
	base, err := repo.CreateCatalogueModel(ctx, &domain.GlobalModel{
		ID:                    modelID,
		Provider:              domain.ProviderOpenAI,
		ModelName:             "pricing-concurrency-live",
		DisplayName:           "Pricing Concurrency Live",
		SupportsInference:     true,
		LifecycleStatus:       domain.ModelStatusActive,
		PricingStatus:         domain.PricingStatusVerified,
		InputCostMicrosPer1M:  100,
		OutputCostMicrosPer1M: 200,
	}, "test")
	if err != nil {
		t.Fatalf("create catalogue model: %v", err)
	}

	const writers = 16
	var wg sync.WaitGroup
	errs := make(chan error, writers)
	for i := range writers {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if i%2 == 0 {
				_, err := repo.UpdateModelPricing(ctx, modelID, int64(100+i), int64(200+i), -1, -1, domain.PricingStatusVerified, "concurrency-test", "", "test")
				errs <- err
				return
			}
			next := *base
			next.InputCostMicrosPer1M = int64(100 + i)
			_, err := repo.UpdateCatalogueModel(ctx, &next, "test")
			errs <- err
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent pricing write failed: %v", err)
		}
	}

	var historyCount, distinctVersions, maxVersion int
	if err := pool.QueryRow(ctx, `SELECT COUNT(*), COUNT(DISTINCT pricing_version), COALESCE(MAX(pricing_version), 0) FROM model_pricing_history WHERE global_model_id = $1`, modelID).Scan(&historyCount, &distinctVersions, &maxVersion); err != nil {
		t.Fatalf("query pricing history: %v", err)
	}
	if historyCount != writers+1 {
		t.Fatalf("expected %d history rows (v1 + one per writer), got %d", writers+1, historyCount)
	}
	if distinctVersions != historyCount {
		t.Fatalf("duplicate pricing versions detected: %d rows but %d distinct versions", historyCount, distinctVersions)
	}
	if maxVersion != historyCount {
		t.Fatalf("expected contiguous versions ending at %d, got max %d", historyCount, maxVersion)
	}
}
