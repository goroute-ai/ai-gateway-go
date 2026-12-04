package storage

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestPostgresSpendOutboxCapacityGaugeAndPoisonQuarantine(t *testing.T) {
	ctx := context.Background()
	pool, err := NewPostgresPool(ctx, livePostgresDSN())
	if err != nil {
		if os.Getenv("GATEWAY_REQUIRE_LIVE_DEPS") == "1" {
			t.Fatalf("PostgreSQL is required: %v", err)
		}
		t.Skipf("skipping live PostgreSQL spend outbox test: %v", err)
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

	var poisonCount atomic.Int64
	first.SetSpendOutboxPoisonObserver(func() { poisonCount.Add(1) })

	// Two independent repository pools must share one cluster-wide capacity gauge.
	start := make(chan struct{})
	var wg sync.WaitGroup
	var inserted, rejected atomic.Int64
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			repo := first
			if i%2 == 1 {
				repo = second
			}
			eventID := fmt.Sprintf("live-cap-%03d", i)
			err := repo.EnqueueSpendEventBounded(ctx, domain.SpendEvent{ID: eventID, OrgID: "org", CostMicros: 1}, 10)
			switch {
			case err == nil:
				inserted.Add(1)
			case errors.Is(err, ErrSpendOutboxCapacity):
				rejected.Add(1)
			default:
				t.Errorf("bounded insert: %v", err)
			}
		}(i)
	}
	close(start)
	wg.Wait()
	if inserted.Load() != 10 || rejected.Load() != 90 {
		t.Fatalf("inserted=%d rejected=%d, want 10/90", inserted.Load(), rejected.Load())
	}
	assertSpendGauge(t, ctx, pool, 10)

	// Replaying an already-inserted event at capacity must not fail or double-count.
	var acceptedID string
	if err := pool.QueryRow(ctx, `SELECT id FROM spend_event_outbox WHERE status = 'pending' LIMIT 1`).Scan(&acceptedID); err != nil {
		t.Fatal(err)
	}
	if err := second.EnqueueSpendEventBounded(ctx, domain.SpendEvent{ID: acceptedID, OrgID: "org", CostMicros: 1}, 10); err != nil {
		t.Fatalf("idempotent replay at capacity: %v", err)
	}
	assertSpendGauge(t, ctx, pool, 10)

	// Drain and acknowledge; capacity must return to zero.
	claimed, err := first.ClaimSpendEvents(ctx, 10, time.Minute)
	if err != nil || len(claimed) != 10 {
		t.Fatalf("claim=%d err=%v, want 10", len(claimed), err)
	}
	ids := make([]string, 0, len(claimed))
	for _, ev := range claimed {
		ids = append(ids, ev.ID)
	}
	if err := first.MarkSpendEventsDelivered(ctx, ids); err != nil {
		t.Fatal(err)
	}
	assertSpendGauge(t, ctx, pool, 0)

	// Drift self-healing rewrites the gauge from the authoritative row count.
	if _, err := pool.Exec(ctx, `UPDATE outbox_capacity_gauges SET pending_count = 999 WHERE outbox_name = 'spend'`); err != nil {
		t.Fatal(err)
	}
	if count, err := first.ReconcileSpendOutboxCapacity(ctx); err != nil || count != 0 {
		t.Fatalf("reconcile count=%d err=%v, want 0", count, err)
	}
	assertSpendGauge(t, ctx, pool, 0)

	// One corrupt payload must be quarantined without blocking five healthy rows.
	for i := 0; i < 5; i++ {
		if err := first.EnqueueSpendEvent(ctx, domain.SpendEvent{ID: fmt.Sprintf("live-ok-%d", i), OrgID: "org", CostMicros: 1}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := pool.Exec(ctx, `INSERT INTO spend_event_outbox (id, payload_json) VALUES ('live-corrupt', '"corrupt"')`); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `UPDATE outbox_capacity_gauges SET pending_count = pending_count + 1 WHERE outbox_name = 'spend'`); err != nil {
		t.Fatal(err)
	}
	claimed, err = first.ClaimSpendEvents(ctx, 10, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if len(claimed) != 5 {
		t.Fatalf("healthy claimed = %d, want 5", len(claimed))
	}
	var corruptStatus, corruptErr string
	if err := pool.QueryRow(ctx, `SELECT status, COALESCE(last_error,'') FROM spend_event_outbox WHERE id='live-corrupt'`).Scan(&corruptStatus, &corruptErr); err != nil {
		t.Fatal(err)
	}
	if corruptStatus != "dead_letter" || !strings.Contains(corruptErr, "corrupt payload_json") {
		t.Fatalf("corrupt row status=%q err=%q", corruptStatus, corruptErr)
	}
	if poisonCount.Load() != 1 {
		t.Fatalf("poison observer calls = %d, want 1", poisonCount.Load())
	}

	// A SQL-invalid event co-batched with healthy events must be isolated by savepoint.
	bad := domain.SpendEvent{
		ID:           "live-savepoint-bad",
		OrgID:        "org",
		DeploymentID: strings.Repeat("d", 100),
		CostMicros:   1,
	}
	if err := first.EnqueueSpendEvent(ctx, bad); err != nil {
		t.Fatal(err)
	}
	var batch []domain.SpendEvent
	for i := 0; i < 4; i++ {
		ev := domain.SpendEvent{ID: fmt.Sprintf("live-savepoint-%d", i), OrgID: "org", CostMicros: 1}
		if err := first.EnqueueSpendEvent(ctx, ev); err != nil {
			t.Fatal(err)
		}
		batch = append(batch, ev)
	}
	batch = append(batch, bad)
	if err := first.RecordSpendBatch(ctx, batch); err != nil {
		t.Fatalf("savepoint fallback: %v", err)
	}
	var deadLettered int
	if err := pool.QueryRow(ctx, `SELECT COUNT(*) FROM spend_event_outbox WHERE id = 'live-savepoint-bad' AND status = 'dead_letter'`).Scan(&deadLettered); err != nil {
		t.Fatal(err)
	}
	if deadLettered != 1 {
		t.Fatalf("SQL-invalid event not quarantined: %d", deadLettered)
	}
	var healthyLogs int
	if err := pool.QueryRow(ctx, `SELECT COUNT(*) FROM spend_logs WHERE id LIKE 'live-savepoint-%' AND id <> 'live-savepoint-bad'`).Scan(&healthyLogs); err != nil {
		t.Fatal(err)
	}
	if healthyLogs != 4 {
		t.Fatalf("healthy savepoint logs = %d, want 4", healthyLogs)
	}

	// Attribution errors must surface instead of returning partial summaries.
	if _, err := pool.Exec(ctx, `ALTER TABLE spend_logs DROP COLUMN virtual_key_id`); err != nil {
		t.Fatal(err)
	}
	// Restore the schema mutation so later tests in this package see the
	// migrated spend_logs shape.
	t.Cleanup(func() {
		cleanupCtx := context.Background()
		cleanupPool, err := NewPostgresPool(cleanupCtx, livePostgresDSN())
		if err != nil {
			t.Logf("restore spend_logs schema: open cleanup pool: %v", err)
			return
		}
		defer cleanupPool.Close()
		if _, err := cleanupPool.Exec(cleanupCtx, `ALTER TABLE spend_logs ADD COLUMN IF NOT EXISTS virtual_key_id VARCHAR(64)`); err != nil {
			t.Logf("restore spend_logs.virtual_key_id: %v", err)
		}
		if _, err := cleanupPool.Exec(cleanupCtx, `CREATE INDEX IF NOT EXISTS idx_spend_logs_key_created ON spend_logs(virtual_key_id, created_at DESC)`); err != nil {
			t.Logf("restore idx_spend_logs_key_created: %v", err)
		}
	})
	if summary, err := first.GetSpendSummary(ctx, "org"); err == nil || summary != nil {
		t.Fatalf("organization breakdown failure returned summary=%+v err=%v", summary, err)
	}
	if summary, err := first.GetTeamSpendSummary(ctx, "org", "team"); err == nil || summary != nil {
		t.Fatalf("team breakdown failure returned summary=%+v err=%v", summary, err)
	}
}

func assertSpendGauge(t *testing.T, ctx context.Context, pool *pgxpool.Pool, want int64) {
	t.Helper()
	var got int64
	if err := pool.QueryRow(ctx, `SELECT pending_count FROM outbox_capacity_gauges WHERE outbox_name = 'spend'`).Scan(&got); err != nil {
		t.Fatalf("read spend capacity gauge: %v", err)
	}
	if got != want {
		t.Fatalf("spend capacity gauge = %d, want %d", got, want)
	}
}
