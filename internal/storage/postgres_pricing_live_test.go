package storage

import (
	"context"
	"os"
	"testing"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestPostgres_PricingHistorySummaryCrossReplicaAndAtomicUpdate(t *testing.T) {
	dsn := os.Getenv("GATEWAY_POSTGRES_DSN")
	if dsn == "" {
		if os.Getenv("GATEWAY_REQUIRE_LIVE_DEPS") == "1" {
			t.Fatal("GATEWAY_POSTGRES_DSN must be set when GATEWAY_REQUIRE_LIVE_DEPS=1")
		}
		t.Skip("GATEWAY_POSTGRES_DSN not set")
	}

	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("pgxpool.New: %v", err)
	}
	defer pool.Close()

	if err := RunMigrationsDir(ctx, pool, "../../migrations"); err != nil {
		t.Fatalf("RunMigrationsDir: %v", err)
	}

	// Construct two independent PostgresRepository instances simulating Replica A and Replica B.
	repoA, err := NewPostgresRepository(ctx, pool)
	if err != nil {
		t.Fatalf("NewPostgresRepository A: %v", err)
	}

	repoB, err := NewPostgresRepository(ctx, pool)
	if err != nil {
		t.Fatalf("NewPostgresRepository B: %v", err)
	}

	modelID := "openai/cross-replica-pricing-test"
	if err := repoA.UpsertGlobalModel(ctx, &domain.GlobalModel{
		ID:                      modelID,
		Provider:                domain.ProviderOpenAI,
		ModelName:               "cross-replica-pricing-test",
		DisplayName:             "Cross Replica Test",
		PricingStatus:           domain.PricingStatusVerified,
		PricingProvenanceSource: "https://example.test/pricing",
		InputCostMicrosPer1M:    500_000,
		OutputCostMicrosPer1M:   1_000_000,
		LifecycleStatus:         domain.ModelStatusActive,
	}); err != nil {
		t.Fatalf("UpsertGlobalModel on A: %v", err)
	}

	// Update pricing on Replica A (transactional UPDATE + INSERT history)
	updated, err := repoA.UpdateModelPricing(
		ctx, modelID,
		900_000, 2_500_000, 100_000, 3_000_000,
		domain.PricingStatusCustom,
		"https://example.test/contract-v2",
		"2026-11-29",
		"auditor-a",
	)
	if err != nil {
		t.Fatalf("UpdateModelPricing on A: %v", err)
	}

	// Replica B MUST read the pricing history and global pricing summary from PostgreSQL (not stale p.mem!)
	histB, err := repoB.ListModelPricingHistory(ctx, modelID)
	if err != nil {
		t.Fatalf("ListModelPricingHistory on B: %v", err)
	}
	if len(histB) == 0 || histB[0].InputCostMicrosPer1M != 900_000 || histB[0].PricingVersion != updated.PricingVersion {
		t.Fatalf("expected Replica B to read updated pricing history from Postgres, got %+v", histB)
	}

	sumB, err := repoB.GetGlobalModelPricingSummary(ctx)
	if err != nil {
		t.Fatalf("GetGlobalModelPricingSummary on B: %v", err)
	}
	if !sumB.HasPricedModels || sumB.InputCostMicrosPer1M < 900_000 || sumB.OutputCostMicrosPer1M < 2_500_000 {
		t.Fatalf("expected Replica B SQL pricing summary to reflect updated rates, got %+v", sumB)
	}

	// Atomic failure check: updating a nonexistent model returns an error without mutating memory
	if _, err := repoA.UpdateModelPricing(ctx, "openai/does-not-exist-9999", 1, 1, 0, 0, domain.PricingStatusVerified, "test", "2026-11-29", "auditor"); err == nil {
		t.Fatal("expected error when updating pricing for nonexistent model")
	}

	// Clean up test row
	_, _ = pool.Exec(ctx, `DELETE FROM model_pricing_history WHERE global_model_id = $1`, modelID)
	_, _ = pool.Exec(ctx, `DELETE FROM global_models WHERE id = $1`, modelID)
}
