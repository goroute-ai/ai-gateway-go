package storage

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
)

// TestPostgresRepository_NoShadowHeapGrowth verifies that PostgresRepository
// retains zero in-memory shadow state across 10,000 virtual-key create/delete
// cycles (regression guard against unbounded in-memory key mirror growth).
func TestPostgresRepository_NoShadowHeapGrowth(t *testing.T) {
	dsn := os.Getenv("GATEWAY_POSTGRES_DSN")
	if dsn == "" {
		if os.Getenv("GATEWAY_REQUIRE_LIVE_DEPS") == "1" {
			t.Fatal("GATEWAY_REQUIRE_LIVE_DEPS=1 set, but GATEWAY_POSTGRES_DSN is empty")
		}
		t.Skip("skipping live PostgreSQL heap-stability test: GATEWAY_POSTGRES_DSN is not set")
	}

	ctx := t.Context()
	pool, err := NewPostgresPool(ctx, dsn)
	if err != nil {
		if os.Getenv("GATEWAY_REQUIRE_LIVE_DEPS") == "1" {
			t.Fatalf("GATEWAY_REQUIRE_LIVE_DEPS=1 set, but PostgreSQL unreachable: %v", err)
		}
		t.Skipf("skipping live PostgreSQL heap-stability test: %v", err)
	}
	defer pool.Close()

	if _, err := pool.Exec(ctx, `DROP SCHEMA public CASCADE; CREATE SCHEMA public;`); err != nil {
		t.Fatalf("reset schema: %v", err)
	}
	if err := RunMigrationsDir(ctx, pool, filepath.Join("..", "..", "migrations")); err != nil {
		t.Fatalf("run migrations: %v", err)
	}

	repo, err := NewPostgresRepository(ctx, pool)
	if err != nil {
		t.Fatalf("NewPostgresRepository: %v", err)
	}
	if err := repo.SeedGlobalCatalogue(ctx, DefaultGlobalCatalogueModels()); err != nil {
		t.Fatalf("SeedGlobalCatalogue: %v", err)
	}

	org := &domain.Organization{Name: "Heap Churn Org", Slug: "heap-churn-org", IsActive: true}
	if err := repo.CreateOrganization(ctx, org); err != nil {
		t.Fatalf("CreateOrganization: %v", err)
	}

	runBatch := func(start, count int) {
		for i := start; i < start+count; i++ {
			sum := sha256.Sum256([]byte(fmt.Sprintf("heap-churn-key-%d", i)))
			vk := &domain.VirtualKey{
				KeyPrefix: "gw-churn",
				KeyHash:   hex.EncodeToString(sum[:]),
				Name:      fmt.Sprintf("churn-%d", i),
				OrgID:     org.ID,
				IsActive:  true,
			}
			if err := repo.CreateVirtualKey(ctx, vk); err != nil {
				t.Fatalf("CreateVirtualKey(%d): %v", i, err)
			}
			if _, err := pool.Exec(ctx, `DELETE FROM virtual_keys WHERE id = $1`, vk.ID); err != nil {
				t.Fatalf("delete virtual key %d: %v", i, err)
			}
		}
	}

	// Warm up pool buffers before taking baseline heap snapshot.
	runBatch(0, 500)
	runtime.GC()
	var before runtime.MemStats
	runtime.ReadMemStats(&before)

	const totalCycles = 10_000
	runBatch(500, totalCycles)
	runtime.GC()
	var after runtime.MemStats
	runtime.ReadMemStats(&after)

	const maxAllowedGrowthBytes = 8 << 20 // 8 MiB generous ceiling; shadow map retention would exceed this
	if after.HeapAlloc > before.HeapAlloc && after.HeapAlloc-before.HeapAlloc > maxAllowedGrowthBytes {
		t.Fatalf("excessive heap growth after %d virtual-key churn cycles: before=%d after=%d delta=%d",
			totalCycles, before.HeapAlloc, after.HeapAlloc, after.HeapAlloc-before.HeapAlloc)
	}
}
