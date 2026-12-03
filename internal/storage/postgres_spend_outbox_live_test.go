package storage

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
)

func TestAuditM19PostgresBoundedOutboxAndSummaryErrors(t *testing.T) {
	ctx := context.Background()
	pool, err := NewPostgresPool(ctx, livePostgresDSN())
	if err != nil {
		if os.Getenv("GATEWAY_REQUIRE_LIVE_DEPS") == "1" {
			t.Fatalf("PostgreSQL is required: %v", err)
		}
		t.Skipf("skipping live PostgreSQL M19 test: %v", err)
	}
	defer pool.Close()
	if _, err := pool.Exec(ctx, `DROP SCHEMA public CASCADE; CREATE SCHEMA public;`); err != nil {
		t.Fatal(err)
	}
	if err := RunMigrationsDir(ctx, pool, filepath.Join("..", "..", "migrations")); err != nil {
		t.Fatal(err)
	}
	first, err := NewPostgresRepository(ctx, pool)
	if err != nil {
		t.Fatal(err)
	}
	second, err := NewPostgresRepository(ctx, pool)
	if err != nil {
		t.Fatal(err)
	}

	start := make(chan struct{})
	var wg sync.WaitGroup
	var inserted, rejected atomic.Int64
	acceptedIDs := make(chan string, 100)
	for i := range 100 {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			repo := first
			if i%2 == 1 {
				repo = second
			}
			err := repo.EnqueueSpendEventBounded(ctx, domain.SpendEvent{ID: fmt.Sprintf("m19-live-%03d", i), OrgID: "org", CostMicros: 1}, 10)
			if err == nil {
				inserted.Add(1)
				acceptedIDs <- fmt.Sprintf("m19-live-%03d", i)
			} else if errors.Is(err, ErrSpendOutboxCapacity) {
				rejected.Add(1)
			} else {
				t.Errorf("bounded insert: %v", err)
			}
		}(i)
	}
	close(start)
	wg.Wait()
	if inserted.Load() != 10 || rejected.Load() != 90 {
		t.Fatalf("inserted=%d rejected=%d, want 10/90", inserted.Load(), rejected.Load())
	}
	if pending, err := first.CountPendingSpendEvents(ctx); err != nil || pending != 10 {
		t.Fatalf("pending=%d err=%v, want 10", pending, err)
	}
	if err := second.EnqueueSpendEventBounded(ctx, domain.SpendEvent{ID: <-acceptedIDs, OrgID: "org", CostMicros: 1}, 10); err != nil {
		t.Fatalf("idempotent replay at capacity: %v", err)
	}

	// Both totals queries remain valid, while their attribution queries must fail explicitly.
	if _, err := pool.Exec(ctx, `ALTER TABLE spend_logs DROP COLUMN virtual_key_id`); err != nil {
		t.Fatal(err)
	}
	if summary, err := first.GetSpendSummary(ctx, "org"); err == nil || summary != nil {
		t.Fatalf("organization breakdown failure returned summary=%+v err=%v", summary, err)
	}
	if summary, err := first.GetTeamSpendSummary(ctx, "org", "team"); err == nil || summary != nil {
		t.Fatalf("team breakdown failure returned summary=%+v err=%v", summary, err)
	}
}
