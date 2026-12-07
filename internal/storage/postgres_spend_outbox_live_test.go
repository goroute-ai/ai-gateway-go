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
	if _, err := pool.Exec(ctx, `UPDATE outbox_capacity_gauges SET pending_count = pending_count + 1 WHERE outbox_name = 'spend' AND shard_id = 0`); err != nil {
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

func TestPostgresSpendOutboxMultiShardConcurrencyAndReconcile(t *testing.T) {
	ctx := t.Context()
	pool, err := NewPostgresPool(ctx, livePostgresDSN())
	if err != nil {
		if os.Getenv("GATEWAY_REQUIRE_LIVE_DEPS") == "1" {
			t.Fatalf("PostgreSQL is required: %v", err)
		}
		t.Skipf("skipping live PostgreSQL multi-shard outbox test: %v", err)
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

	t.Run("ConcurrentSpendEnqueueQuarantineAndDelivery", func(t *testing.T) {
		verifyMultiShardSpendLifecycle(t, ctx, pool, first, second)
	})
	t.Run("ReconcileSpendShardDrift", func(t *testing.T) {
		verifySpendShardReconciliation(t, ctx, pool, first)
	})
	t.Run("MultiShardAuditSIEMDeliveryAndReconcile", func(t *testing.T) {
		verifyMultiShardAuditSIEMLifecycle(t, ctx, pool, first)
	})
}

func verifyMultiShardSpendLifecycle(t *testing.T, ctx context.Context, pool *pgxpool.Pool, first, second *PostgresRepository) {
	t.Helper()
	const limit = 64
	start := make(chan struct{})
	var wg sync.WaitGroup
	var inserted atomic.Int64
	for i := range limit {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			repo := first
			if i%2 == 1 {
				repo = second
			}
			ev := domain.SpendEvent{
				ID:         fmt.Sprintf("multi-shard-%03d", i),
				OrgID:      "org",
				CostMicros: 1,
			}
			if err := repo.EnqueueSpendEventBounded(ctx, ev, limit); err != nil {
				t.Errorf("concurrent multi-shard enqueue %d: %v", i, err)
				return
			}
			inserted.Add(1)
		}(i)
	}
	close(start)
	wg.Wait()
	if inserted.Load() != limit {
		t.Fatalf("inserted = %d, want %d", inserted.Load(), limit)
	}
	assertSpendGauge(t, ctx, pool, limit)

	// Saturated sum across all 16 shards must reject additional bounded inserts.
	if err := first.EnqueueSpendEventBounded(ctx, domain.SpendEvent{ID: "multi-shard-overflow", OrgID: "org", CostMicros: 1}, limit); !errors.Is(err, ErrSpendOutboxCapacity) {
		t.Fatalf("overflow enqueue err = %v, want ErrSpendOutboxCapacity", err)
	}

	assertMultiShardSpread(t, ctx, pool, "spend", "spend_event_outbox", `id LIKE 'multi-shard-%'`)
	assertPerShardGaugeMatchesOutbox(t, ctx, pool, "spend", "spend_event_outbox")

	// Inject a corrupt poison row on a non-zero shard (shard 5) and verify
	// claim + poison quarantine + delivery returns every single shard to zero.
	if _, err := pool.Exec(ctx, `INSERT INTO spend_event_outbox (id, payload_json, gauge_shard) VALUES ('multi-shard-corrupt', '"corrupt"', 5)`); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `UPDATE outbox_capacity_gauges SET pending_count = pending_count + 1 WHERE outbox_name = 'spend' AND shard_id = 5`); err != nil {
		t.Fatal(err)
	}
	claimed, err := first.ClaimSpendEvents(ctx, limit+10, time.Minute)
	if err != nil || len(claimed) != limit {
		t.Fatalf("claimed healthy = %d err=%v, want %d", len(claimed), err, limit)
	}
	ids := make([]string, 0, len(claimed))
	for _, ev := range claimed {
		ids = append(ids, ev.ID)
	}
	if err := first.MarkSpendEventsDelivered(ctx, ids); err != nil {
		t.Fatal(err)
	}
	assertSpendGauge(t, ctx, pool, 0)
	assertAllGaugeShardsZero(t, ctx, pool, "spend")
}

func verifySpendShardReconciliation(t *testing.T, ctx context.Context, pool *pgxpool.Pool, repo *PostgresRepository) {
	t.Helper()
	for i := range 3 {
		if err := repo.EnqueueSpendEvent(ctx, domain.SpendEvent{
			ID:         fmt.Sprintf("reconcile-spend-%d", i),
			OrgID:      "org",
			CostMicros: 1,
		}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := pool.Exec(ctx, `UPDATE outbox_capacity_gauges SET pending_count = shard_id * 10 + 7 WHERE outbox_name = 'spend'`); err != nil {
		t.Fatal(err)
	}
	reconciled, err := repo.ReconcileSpendOutboxCapacity(ctx)
	if err != nil || reconciled != 3 {
		t.Fatalf("reconciled spend count = %d err=%v, want 3", reconciled, err)
	}
	assertSpendGauge(t, ctx, pool, 3)
	assertPerShardGaugeMatchesOutbox(t, ctx, pool, "spend", "spend_event_outbox")
}

func verifyMultiShardAuditSIEMLifecycle(t *testing.T, ctx context.Context, pool *pgxpool.Pool, repo *PostgresRepository) {
	t.Helper()
	for i := range 24 {
		if err := repo.EnqueueAuditSIEMOutboxEvent(ctx, &domain.AuditLog{
			ID:     fmt.Sprintf("siem-multi-%02d", i),
			Action: "key.created",
		}, 64); err != nil {
			t.Fatal(err)
		}
	}
	assertMultiShardSpread(t, ctx, pool, "audit_siem", "audit_siem_outbox", "TRUE")
	if _, err := pool.Exec(ctx, `UPDATE outbox_capacity_gauges SET pending_count = 77 WHERE outbox_name = 'audit_siem'`); err != nil {
		t.Fatal(err)
	}
	siemTotal, err := repo.ReconcileAuditSIEMOutboxCapacity(ctx)
	if err != nil || siemTotal != 24 {
		t.Fatalf("reconcile SIEM count=%d err=%v, want 24", siemTotal, err)
	}
	assertPerShardGaugeMatchesOutbox(t, ctx, pool, "audit_siem", "audit_siem_outbox")
	siemClaimed, err := repo.ClaimAuditSIEMOutboxBatch(ctx, "owner-multi", 32, time.Minute)
	if err != nil || len(siemClaimed) != 24 {
		t.Fatalf("claim SIEM = %d err=%v, want 24", len(siemClaimed), err)
	}
	siemIDs := make([]string, 0, len(siemClaimed))
	for _, ev := range siemClaimed {
		siemIDs = append(siemIDs, ev.ID)
	}
	if err := repo.MarkAuditSIEMOutboxDelivered(ctx, "owner-multi", siemIDs); err != nil {
		t.Fatal(err)
	}
	pending, dead, err := repo.GetAuditSIEMOutboxDepths(ctx)
	if err != nil || pending != 0 || dead != 0 {
		t.Fatalf("after SIEM delivery pending=%d dead=%d err=%v, want 0/0", pending, dead, err)
	}
	assertAllGaugeShardsZero(t, ctx, pool, "audit_siem")
}

func assertMultiShardSpread(t *testing.T, ctx context.Context, pool *pgxpool.Pool, outboxName, tableName, predicate string) {
	t.Helper()
	var distinctRowShards, activeGaugeShards int
	rowQuery := fmt.Sprintf(`SELECT COUNT(DISTINCT gauge_shard) FROM %s WHERE %s`, tableName, predicate)
	if err := pool.QueryRow(ctx, rowQuery).Scan(&distinctRowShards); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `SELECT COUNT(*) FROM outbox_capacity_gauges WHERE outbox_name = $1 AND pending_count > 0`, outboxName).Scan(&activeGaugeShards); err != nil {
		t.Fatal(err)
	}
	if distinctRowShards <= 1 || activeGaugeShards <= 1 {
		t.Fatalf("expected multi-shard distribution for %s, got rowShards=%d gaugeShards=%d", outboxName, distinctRowShards, activeGaugeShards)
	}
}

func assertAllGaugeShardsZero(t *testing.T, ctx context.Context, pool *pgxpool.Pool, outboxName string) {
	t.Helper()
	var nonZeroShards int
	if err := pool.QueryRow(ctx, `SELECT COUNT(*) FROM outbox_capacity_gauges WHERE outbox_name = $1 AND pending_count <> 0`, outboxName).Scan(&nonZeroShards); err != nil {
		t.Fatal(err)
	}
	if nonZeroShards != 0 {
		t.Fatalf("expected all 16 %s gauge shards at 0, got %d non-zero shards", outboxName, nonZeroShards)
	}
}

func assertSpendGauge(t *testing.T, ctx context.Context, pool *pgxpool.Pool, want int64) {
	t.Helper()
	var got int64
	if err := pool.QueryRow(ctx, `SELECT COALESCE(SUM(pending_count), 0) FROM outbox_capacity_gauges WHERE outbox_name = 'spend'`).Scan(&got); err != nil {
		t.Fatalf("read spend capacity gauge: %v", err)
	}
	if got != want {
		t.Fatalf("spend capacity gauge = %d, want %d", got, want)
	}
}

func assertPerShardGaugeMatchesOutbox(t *testing.T, ctx context.Context, pool *pgxpool.Pool, outboxName, tableName string) {
	t.Helper()
	query := fmt.Sprintf(`
		WITH expected AS (
			SELECT s.shard_id::SMALLINT AS shard_id,
			       COALESCE(c.cnt, 0) AS expected_cnt
			FROM generate_series(0, 15) AS s(shard_id)
			LEFT JOIN (
				SELECT gauge_shard, COUNT(*)::BIGINT AS cnt
				FROM %s
				WHERE status IN ('pending', 'processing')
				GROUP BY gauge_shard
			) c ON c.gauge_shard = s.shard_id
		)
		SELECT COUNT(*)
		FROM expected e
		LEFT JOIN outbox_capacity_gauges g
		  ON g.outbox_name = $1 AND g.shard_id = e.shard_id
		WHERE COALESCE(g.pending_count, -1) <> e.expected_cnt`, tableName)
	var mismatches int
	if err := pool.QueryRow(ctx, query, outboxName).Scan(&mismatches); err != nil {
		t.Fatalf("verify per-shard gauge parity for %s: %v", outboxName, err)
	}
	if mismatches != 0 {
		t.Fatalf("found %d mismatched gauge shards for %s", mismatches, outboxName)
	}
}
