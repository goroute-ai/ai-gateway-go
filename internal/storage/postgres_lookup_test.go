package storage

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
)

func TestPostgresRepositoryCoalescesConcurrentLookupMisses(t *testing.T) {
	repo := &PostgresRepository{}
	started := make(chan struct{})
	release := make(chan struct{})
	var calls atomic.Int32
	lookup := func(context.Context) (any, error) {
		calls.Add(1)
		close(started)
		<-release
		return "shared-result", nil
	}

	const followers = 8
	results := make(chan any, followers+1)
	errs := make(chan error, followers+1)
	var wg sync.WaitGroup
	for i := 0; i < followers+1; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			value, err := repo.coalesceLookup(context.Background(), "guardrail:org", lookup)
			results <- value
			errs <- err
		}()
		if i == 0 {
			<-started
		}
	}
	// Keep the leader inside the callback long enough for the remaining callers
	// to join the same in-flight lookup.
	time.Sleep(20 * time.Millisecond)
	close(release)
	wg.Wait()
	close(results)
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("coalesced lookup returned error: %v", err)
		}
	}
	for result := range results {
		if result != "shared-result" {
			t.Fatalf("coalesced result = %#v", result)
		}
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("lookup callback ran %d times, want once", got)
	}
}

func TestNewPostgresRepository_RejectsNilPool(t *testing.T) {
	t.Parallel()
	repo, err := NewPostgresRepository(t.Context(), nil)
	if repo != nil {
		t.Fatalf("expected nil repo, got %#v", repo)
	}
	if !errors.Is(err, errPostgresPoolUninitialized) {
		t.Fatalf("NewPostgresRepository(nil) err = %v, want %v", err, errPostgresPoolUninitialized)
	}
}

func TestPostgresRepository_GlobalModelNilPoolFailsClosed(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	pg := &PostgresRepository{}

	if got := pg.GlobalModelCatalogSize(); got != 0 {
		t.Fatalf("GlobalModelCatalogSize() = %d, want 0", got)
	}
	if got := pg.PricingSummaryRebuilds(); got != 0 {
		t.Fatalf("PricingSummaryRebuilds() = %d, want 0", got)
	}

	checks := []struct {
		name string
		err  error
	}{
		{"SeedGlobalCatalogue", pg.SeedGlobalCatalogue(ctx, DefaultGlobalCatalogueModels())},
		{"UpsertGlobalModel", pg.UpsertGlobalModel(ctx, &domain.GlobalModel{ID: "openai/gpt-4.1"})},
		{"CreateCatalogueModel", func() error {
			_, err := pg.CreateCatalogueModel(ctx, &domain.GlobalModel{ID: "openai/x"}, "admin")
			return err
		}()},
		{"UpdateCatalogueModel", func() error {
			_, err := pg.UpdateCatalogueModel(ctx, &domain.GlobalModel{ID: "openai/x"}, "admin")
			return err
		}()},
		{"GetGlobalModel", func() error { _, err := pg.GetGlobalModel(ctx, "openai/gpt-4.1"); return err }()},
		{"ListGlobalModels", func() error { _, err := pg.ListGlobalModels(ctx); return err }()},
		{"ListGlobalModelsByName", func() error { _, err := pg.ListGlobalModelsByName(ctx, domain.ProviderOpenAI, "gpt-4.1"); return err }()},
		{"GetGlobalModelPricingSummary", func() error { _, err := pg.GetGlobalModelPricingSummary(ctx); return err }()},
		{"UpdateModelPricing", func() error {
			_, err := pg.UpdateModelPricing(ctx, "openai/gpt-4.1", 100, 200, 0, 0, domain.PricingStatusVerified, "test", "2026-01-01", "admin")
			return err
		}()},
		{"ListModelPricingHistory", func() error { _, err := pg.ListModelPricingHistory(ctx, "openai/gpt-4.1"); return err }()},
		{"GetKEKState", func() error { _, err := pg.GetKEKState(ctx); return err }()},
		{"UpsertKEKState", func() error { _, err := pg.UpsertKEKState(ctx, "fp", "admin"); return err }()},
	}
	for _, tc := range checks {
		if !errors.Is(tc.err, errPostgresPoolUninitialized) {
			t.Errorf("%s: got %v, want %v", tc.name, tc.err, errPostgresPoolUninitialized)
		}
	}
}
