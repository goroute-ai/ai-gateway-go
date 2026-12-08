package storage

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/migrations"
	"github.com/jackc/pgx/v5/pgxpool"
)

const revertOutboxGaugeShardsDownSQL = `
WITH totals AS (
    SELECT outbox_name, COALESCE(SUM(pending_count), 0) AS total_pending
    FROM outbox_capacity_gauges
    GROUP BY outbox_name
)
INSERT INTO outbox_capacity_gauges (outbox_name, shard_id, pending_count, updated_at)
SELECT outbox_name, 0, total_pending, NOW()
FROM totals
ON CONFLICT (outbox_name, shard_id) DO UPDATE
SET pending_count = EXCLUDED.pending_count,
    updated_at = NOW();

DELETE FROM outbox_capacity_gauges
WHERE shard_id > 0;

ALTER TABLE outbox_capacity_gauges
    DROP CONSTRAINT IF EXISTS outbox_capacity_gauges_pkey;

ALTER TABLE outbox_capacity_gauges
    DROP COLUMN IF EXISTS shard_id;

ALTER TABLE outbox_capacity_gauges
    ADD PRIMARY KEY (outbox_name);

ALTER TABLE spend_event_outbox
    DROP COLUMN IF EXISTS gauge_shard;

ALTER TABLE audit_siem_outbox
    DROP COLUMN IF EXISTS gauge_shard;
`

func seedLegacySchemaMigrations(t *testing.T, ctx context.Context, pool *pgxpool.Pool, maxNum int) int {
	t.Helper()
	if _, err := pool.Exec(ctx, `DELETE FROM schema_migrations`); err != nil {
		t.Fatalf("clear schema_migrations: %v", err)
	}
	count := 0
	for n := 1; n <= maxNum; n++ {
		if n == 9 {
			continue
		}
		var name string
		switch n {
		case 1:
			name = "0001_init_schema.up.sql"
		case 57:
			name = requiredLegacyV040Migration
		case 58:
			name = legacyOutboxShardBridgeMigration
		default:
			name = fmt.Sprintf("%04d_legacy_migration.up.sql", n)
		}
		if _, err := pool.Exec(ctx, `INSERT INTO schema_migrations (filename, checksum) VALUES ($1, $2)`, name, fmt.Sprintf("legacy-sha256-%04d", n)); err != nil {
			t.Fatalf("insert legacy migration %s: %v", name, err)
		}
		count++
	}
	return count
}

func assertNoLeakedVerifySchemas(t *testing.T, ctx context.Context, pool *pgxpool.Pool) {
	t.Helper()
	var leaked int
	if err := pool.QueryRow(ctx, `
		SELECT COUNT(*)
		FROM pg_namespace
		WHERE nspname LIKE $1
	`, baselineVerifySchemaPrefix+"%").Scan(&leaked); err != nil {
		t.Fatalf("check leaked verification schemas: %v", err)
	}
	if leaked != 0 {
		t.Fatalf("expected 0 leaked verification schemas, found %d", leaked)
	}
}

func TestPostgres_AdoptBaseline_V040BridgeAndEndToEnd(t *testing.T) {
	ctx := t.Context()
	pool := openLivePostgresPoolForMigrationTest(t)
	resetPublicSchema(t, pool)
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `DROP SCHEMA public CASCADE; CREATE SCHEMA public;`)
	})

	migrationsDir := filepath.Join("..", "..", "migrations")
	baselineBytes, err := os.ReadFile(filepath.Join(migrationsDir, consolidatedBaselineMigration))
	if err != nil {
		t.Fatalf("read baseline SQL: %v", err)
	}
	expectedChecksum := migrationChecksum(baselineBytes)

	// Start from consolidated baseline, then revert 0058 outbox gauge sharding
	// and seed legacy 0001..0057 schema_migrations rows to simulate a live v0.4.0 DB.
	if err := RunMigrationsDir(ctx, pool, migrationsDir); err != nil {
		t.Fatalf("seed baseline schema: %v", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE outbox_capacity_gauges SET pending_count = 42 WHERE outbox_name = 'spend' AND shard_id = 0`); err != nil {
		t.Fatalf("seed spend gauge pending_count: %v", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE outbox_capacity_gauges SET pending_count = 7 WHERE outbox_name = 'audit_siem' AND shard_id = 0`); err != nil {
		t.Fatalf("seed audit_siem gauge pending_count: %v", err)
	}
	if _, err := pool.Exec(ctx, revertOutboxGaugeShardsDownSQL); err != nil {
		t.Fatalf("revert 0058 gauge sharding to simulate v0.4.0: %v", err)
	}
	legacyCount := seedLegacySchemaMigrations(t, ctx, pool, 57)

	// 1. Normal migration runner must fail closed with ErrLegacyPreConsolidationSchema.
	if err := RunMigrationsDir(ctx, pool, migrationsDir); !errors.Is(err, ErrLegacyPreConsolidationSchema) {
		t.Fatalf("expected ErrLegacyPreConsolidationSchema before adoption, got %v", err)
	}

	// 2. Dry-run adoption must verify the post-bridge schema without mutating DB state.
	dryReport, err := AdoptBaselineDirOrFS(ctx, pool, migrationsDir, migrations.UpFS, AdoptBaselineOptions{DryRun: true})
	if err != nil {
		t.Fatalf("AdoptBaseline dry-run failed: %v", err)
	}
	assertExpectedV040AdoptReport(t, "dry-run", dryReport, legacyCount, expectedChecksum)
	assertV040DryRunUnchanged(t, ctx, pool, legacyCount)

	// 3. Real adoption must bridge 0057 -> 0058 atomically, preserve pending_count, and rewrite schema_migrations.
	report, err := AdoptBaselineDirOrFS(ctx, pool, migrationsDir, migrations.UpFS, AdoptBaselineOptions{DryRun: false})
	if err != nil {
		t.Fatalf("AdoptBaseline live run failed: %v", err)
	}
	assertExpectedV040AdoptReport(t, "live", report, legacyCount, expectedChecksum)
	assertV040AdoptedState(t, ctx, pool, expectedChecksum)

	// 4. Re-running adoption must be an idempotent no-op.
	secondReport, err := AdoptBaselineDirOrFS(ctx, pool, migrationsDir, migrations.UpFS, AdoptBaselineOptions{DryRun: false})
	if err != nil {
		t.Fatalf("second AdoptBaseline failed: %v", err)
	}
	if !secondReport.AlreadyConsolidated || secondReport.AppliedOutboxShardDelta || secondReport.ReplacedLegacyRows != 0 {
		t.Fatalf("expected idempotent AlreadyConsolidated report, got %+v", secondReport)
	}

	// 5. Subsequent 0002 migration and live repository outbox writes must succeed.
	assertPostAdoptMigrationAndOutboxWrites(t, ctx, pool, baselineBytes)
}

func assertExpectedV040AdoptReport(t *testing.T, phase string, report AdoptBaselineReport, legacyCount int, expectedChecksum string) {
	t.Helper()
	if report.AlreadyConsolidated || !report.AppliedOutboxShardDelta || report.ReplacedLegacyRows != legacyCount ||
		report.BaselineChecksum != expectedChecksum || report.VerificationMode != verificationModeReferenceSchema {
		t.Fatalf("unexpected %s report: %+v", phase, report)
	}
}

func assertV040DryRunUnchanged(t *testing.T, ctx context.Context, pool *pgxpool.Pool, legacyCount int) {
	t.Helper()
	assertNoLeakedVerifySchemas(t, ctx, pool)
	var shardColExists bool
	if err := pool.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM information_schema.columns
			WHERE table_schema = 'public' AND table_name = 'outbox_capacity_gauges' AND column_name = 'shard_id'
		)
	`).Scan(&shardColExists); err != nil {
		t.Fatalf("check shard_id after dry-run: %v", err)
	}
	if shardColExists {
		t.Fatal("expected dry-run adoption not to persist outbox_capacity_gauges.shard_id")
	}
	var migCountAfterDryRun int
	if err := pool.QueryRow(ctx, `SELECT COUNT(*) FROM schema_migrations`).Scan(&migCountAfterDryRun); err != nil {
		t.Fatalf("count schema_migrations after dry-run: %v", err)
	}
	if migCountAfterDryRun != legacyCount {
		t.Fatalf("expected %d legacy schema_migrations rows intact after dry-run, got %d", legacyCount, migCountAfterDryRun)
	}
}

func assertV040AdoptedState(t *testing.T, ctx context.Context, pool *pgxpool.Pool, expectedChecksum string) {
	t.Helper()
	assertNoLeakedVerifySchemas(t, ctx, pool)

	var spendShard0Pending, auditShard0Pending int64
	if err := pool.QueryRow(ctx, `SELECT pending_count FROM outbox_capacity_gauges WHERE outbox_name = 'spend' AND shard_id = 0`).Scan(&spendShard0Pending); err != nil {
		t.Fatalf("query spend shard 0 pending_count: %v", err)
	}
	if err := pool.QueryRow(ctx, `SELECT pending_count FROM outbox_capacity_gauges WHERE outbox_name = 'audit_siem' AND shard_id = 0`).Scan(&auditShard0Pending); err != nil {
		t.Fatalf("query audit_siem shard 0 pending_count: %v", err)
	}
	if spendShard0Pending != 42 || auditShard0Pending != 7 {
		t.Fatalf("expected preserved pending_count (spend=42, audit_siem=7), got spend=%d audit_siem=%d", spendShard0Pending, auditShard0Pending)
	}

	assertBaselineSeedRows(t, ctx, pool)
	var recordedFilename, recordedChecksum string
	var recordedRows int
	if err := pool.QueryRow(ctx, `SELECT COUNT(*) FROM schema_migrations`).Scan(&recordedRows); err != nil {
		t.Fatalf("count schema_migrations after adoption: %v", err)
	}
	if recordedRows != 1 {
		t.Fatalf("expected 1 schema_migrations row after adoption, got %d", recordedRows)
	}
	if err := pool.QueryRow(ctx, `SELECT filename, checksum FROM schema_migrations`).Scan(&recordedFilename, &recordedChecksum); err != nil {
		t.Fatalf("query schema_migrations after adoption: %v", err)
	}
	if recordedFilename != consolidatedBaselineMigration || recordedChecksum != expectedChecksum {
		t.Fatalf("unexpected schema_migrations row: filename=%q checksum=%q wantChecksum=%q", recordedFilename, recordedChecksum, expectedChecksum)
	}
}

func assertPostAdoptMigrationAndOutboxWrites(t *testing.T, ctx context.Context, pool *pgxpool.Pool, baselineBytes []byte) {
	t.Helper()
	probeDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(probeDir, consolidatedBaselineMigration), baselineBytes, 0o600); err != nil {
		t.Fatalf("copy baseline to probe dir: %v", err)
	}
	probeSQL := "CREATE TABLE IF NOT EXISTS post_adopt_probe (id TEXT PRIMARY KEY);\n"
	if err := os.WriteFile(filepath.Join(probeDir, "0002_post_adopt_probe.up.sql"), []byte(probeSQL), 0o600); err != nil {
		t.Fatalf("write 0002 probe migration: %v", err)
	}
	if err := RunMigrationsDir(ctx, pool, probeDir); err != nil {
		t.Fatalf("RunMigrationsDir with 0002_post_adopt_probe failed: %v", err)
	}
	var probeTableExists bool
	if err := pool.QueryRow(ctx, `SELECT to_regclass('post_adopt_probe') IS NOT NULL`).Scan(&probeTableExists); err != nil || !probeTableExists {
		t.Fatalf("expected post_adopt_probe table to exist (exists=%v, err=%v)", probeTableExists, err)
	}

	repo, err := NewPostgresRepository(ctx, pool)
	if err != nil {
		t.Fatalf("NewPostgresRepository: %v", err)
	}
	if err := repo.EnqueueSpendEventBounded(ctx, domain.SpendEvent{
		ID:             "spend-post-adopt-1",
		RequestID:      "req-post-adopt-1",
		OrgID:          "org-post-adopt",
		Endpoint:       "/v1/chat/completions",
		RequestedModel: "gpt-4o-mini",
		ResolvedModel:  "gpt-4o-mini",
		Provider:       domain.ProviderOpenAI,
		CostMicros:     1250,
		StatusCode:     200,
		CreatedAt:      time.Now().UTC(),
		PricingVersion: 1,
		PricingStatus:  domain.PricingStatusVerified,
		Modality:       domain.ModalityChat,
	}, 1000); err != nil {
		t.Fatalf("EnqueueSpendEventBounded after adoption failed: %v", err)
	}
	if err := repo.EnqueueAuditSIEMOutboxEvent(ctx, &domain.AuditLog{
		ID:         "audit-post-adopt-1",
		OrgID:      "org-post-adopt",
		ActorID:    "actor-1",
		Action:     "baseline.adopted",
		Resource:   "schema",
		ResourceID: "0001_initial_schema",
		CreatedAt:  time.Now().UTC(),
	}, 1000); err != nil {
		t.Fatalf("EnqueueAuditSIEMOutboxEvent after adoption failed: %v", err)
	}
}

func TestPostgres_AdoptBaseline_PreConsolidation0058NoDelta(t *testing.T) {
	ctx := t.Context()
	pool := openLivePostgresPoolForMigrationTest(t)
	resetPublicSchema(t, pool)
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `DROP SCHEMA public CASCADE; CREATE SCHEMA public;`)
	})

	migrationsDir := filepath.Join("..", "..", "migrations")
	if err := RunMigrationsDir(ctx, pool, migrationsDir); err != nil {
		t.Fatalf("seed baseline schema: %v", err)
	}
	legacyCount := seedLegacySchemaMigrations(t, ctx, pool, 58)

	report, err := AdoptBaselineDir(ctx, pool, migrationsDir, AdoptBaselineOptions{DryRun: false})
	if err != nil {
		t.Fatalf("AdoptBaselineDir on 0058 schema failed: %v", err)
	}
	if report.AlreadyConsolidated || report.AppliedOutboxShardDelta || report.ReplacedLegacyRows != legacyCount || report.VerificationMode != verificationModeReferenceSchema {
		t.Fatalf("unexpected 0058 adoption report: %+v", report)
	}
	assertNoLeakedVerifySchemas(t, ctx, pool)
}

func TestPostgres_AdoptBaseline_FailClosedNegativeCases(t *testing.T) {
	ctx := t.Context()
	pool := openLivePostgresPoolForMigrationTest(t)
	migrationsDir := filepath.Join("..", "..", "migrations")
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `DROP SCHEMA public CASCADE; CREATE SCHEMA public;`)
	})

	t.Run("empty database without schema_migrations", func(t *testing.T) {
		resetPublicSchema(t, pool)
		_, err := AdoptBaselineDir(ctx, pool, migrationsDir, AdoptBaselineOptions{})
		if !errors.Is(err, ErrBaselineAdoptRequiresLegacySchema) {
			t.Fatalf("expected ErrBaselineAdoptRequiresLegacySchema, got %v", err)
		}
	})

	t.Run("empty schema_migrations table with zero rows", func(t *testing.T) {
		resetPublicSchema(t, pool)
		if _, err := pool.Exec(ctx, `CREATE TABLE schema_migrations (filename TEXT PRIMARY KEY, applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), checksum TEXT NOT NULL DEFAULT '')`); err != nil {
			t.Fatalf("create empty schema_migrations: %v", err)
		}
		_, err := AdoptBaselineDir(ctx, pool, migrationsDir, AdoptBaselineOptions{})
		if !errors.Is(err, ErrBaselineAdoptRequiresLegacySchema) {
			t.Fatalf("expected ErrBaselineAdoptRequiresLegacySchema, got %v", err)
		}
	})

	t.Run("pre-v0.4.0 database missing 0057", func(t *testing.T) {
		resetPublicSchema(t, pool)
		if err := RunMigrationsDir(ctx, pool, migrationsDir); err != nil {
			t.Fatalf("seed baseline schema: %v", err)
		}
		seedLegacySchemaMigrations(t, ctx, pool, 48)
		_, err := AdoptBaselineDir(ctx, pool, migrationsDir, AdoptBaselineOptions{})
		if !errors.Is(err, ErrBaselineAdoptUnsupportedLegacyVersion) {
			t.Fatalf("expected ErrBaselineAdoptUnsupportedLegacyVersion, got %v", err)
		}
	})

	t.Run("drifted schema with dropped column and deprecated table rolls back cleanly", func(t *testing.T) {
		resetPublicSchema(t, pool)
		if err := RunMigrationsDir(ctx, pool, migrationsDir); err != nil {
			t.Fatalf("seed baseline schema: %v", err)
		}
		if _, err := pool.Exec(ctx, revertOutboxGaugeShardsDownSQL); err != nil {
			t.Fatalf("revert 0058: %v", err)
		}
		if _, err := pool.Exec(ctx, `
			ALTER TABLE virtual_keys DROP COLUMN allowed_routing_tags;
			CREATE TABLE user_credentials (id TEXT PRIMARY KEY);
		`); err != nil {
			t.Fatalf("introduce schema drift: %v", err)
		}
		legacyCount := seedLegacySchemaMigrations(t, ctx, pool, 57)

		_, err := AdoptBaselineDir(ctx, pool, migrationsDir, AdoptBaselineOptions{DryRun: false})
		if !errors.Is(err, ErrBaselineSchemaMismatch) {
			t.Fatalf("expected ErrBaselineSchemaMismatch, got %v", err)
		}
		if !strings.Contains(err.Error(), "virtual_keys.allowed_routing_tags") || !strings.Contains(err.Error(), "user_credentials") {
			t.Fatalf("expected mismatch details for dropped column and deprecated table, got %v", err)
		}
		assertNoLeakedVerifySchemas(t, ctx, pool)

		// Verify the entire transaction rolled back: shard_id remains absent and legacy rows remain intact.
		var shardColExists bool
		if err := pool.QueryRow(ctx, `
			SELECT EXISTS (
				SELECT 1 FROM information_schema.columns
				WHERE table_schema = 'public' AND table_name = 'outbox_capacity_gauges' AND column_name = 'shard_id'
			)
		`).Scan(&shardColExists); err != nil {
			t.Fatalf("check shard_id after failed adoption: %v", err)
		}
		if shardColExists {
			t.Fatal("expected failed adoption rollback to revert outbox_capacity_gauges.shard_id")
		}
		var remainingRows int
		if err := pool.QueryRow(ctx, `SELECT COUNT(*) FROM schema_migrations`).Scan(&remainingRows); err != nil {
			t.Fatalf("count schema_migrations after failed adoption: %v", err)
		}
		if remainingRows != legacyCount {
			t.Fatalf("expected %d legacy schema_migrations rows preserved after rollback, got %d", legacyCount, remainingRows)
		}
	})
}

func TestPostgres_AdoptBaseline_StaticManifestParity(t *testing.T) {
	ctx := t.Context()
	pool := openLivePostgresPoolForMigrationTest(t)
	resetPublicSchema(t, pool)
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `DROP SCHEMA public CASCADE; CREATE SCHEMA public;`)
	})

	migrationsDir := filepath.Join("..", "..", "migrations")
	if err := RunMigrationsDir(ctx, pool, migrationsDir); err != nil {
		t.Fatalf("RunMigrationsDir baseline failed: %v", err)
	}

	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin tx: %v", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	live, err := introspectBaselineSchema(ctx, tx, publicSchemaName)
	if err != nil {
		t.Fatalf("introspect public schema: %v", err)
	}
	staticSnap := buildStaticBaselineSnapshot()

	// Forward diff: live must satisfy every static manifest expectation.
	if diffs := compareBaselineSnapshots(live, staticSnap); len(diffs) != 0 {
		t.Fatalf("live baseline schema failed static manifest comparison: %v", diffs)
	}

	// Reverse diff: static manifest must not omit any table, column, or primary key present in live 0001_initial_schema.up.sql.
	if len(live.tables) != len(staticSnap.tables) {
		t.Fatalf("table count drift: live=%d static=%d", len(live.tables), len(staticSnap.tables))
	}
	for tbl := range live.tables {
		if _, ok := staticSnap.tables[tbl]; !ok {
			t.Fatalf("static manifest missing table %s present in 0001_initial_schema.up.sql", tbl)
		}
		if !slices.Equal(live.primaryKeys[tbl], staticSnap.primaryKeys[tbl]) {
			t.Fatalf("primary key drift on %s: live=%v static=%v", tbl, live.primaryKeys[tbl], staticSnap.primaryKeys[tbl])
		}
		if len(live.columns[tbl]) != len(staticSnap.columns[tbl]) {
			t.Fatalf("column count drift on %s: live=%d static=%d", tbl, len(live.columns[tbl]), len(staticSnap.columns[tbl]))
		}
		for col, liveSpec := range live.columns[tbl] {
			staticSpec, ok := staticSnap.columns[tbl][col]
			if !ok {
				t.Fatalf("static manifest missing column %s.%s", tbl, col)
			}
			if liveSpec != staticSpec {
				t.Fatalf("column spec drift on %s.%s: live=%+v static=%+v", tbl, col, liveSpec, staticSpec)
			}
		}
	}

	seedDiffs, err := verifyBaselineOperationalSeeds(ctx, tx, live)
	if err != nil {
		t.Fatalf("verifyBaselineOperationalSeeds: %v", err)
	}
	if len(seedDiffs) != 0 {
		t.Fatalf("unexpected operational seed diffs on fresh baseline: %v", seedDiffs)
	}
}

func TestPostgres_AdoptBaseline_FallbackStaticManifestOnInsufficientPrivilege(t *testing.T) {
	ctx := t.Context()
	pool := openLivePostgresPoolForMigrationTest(t)
	resetPublicSchema(t, pool)
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `DROP SCHEMA public CASCADE; CREATE SCHEMA public;`)
	})

	migrationsDir := filepath.Join("..", "..", "migrations")
	baselineBytes, err := os.ReadFile(filepath.Join(migrationsDir, consolidatedBaselineMigration))
	if err != nil {
		t.Fatalf("read baseline SQL: %v", err)
	}
	if err := RunMigrationsDir(ctx, pool, migrationsDir); err != nil {
		t.Fatalf("RunMigrationsDir baseline failed: %v", err)
	}

	const restrictedRole = "goroute_baseline_verify_nocreate"
	if _, err := pool.Exec(ctx, `
		DO $$
		BEGIN
			IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'goroute_baseline_verify_nocreate') THEN
				CREATE ROLE goroute_baseline_verify_nocreate NOLOGIN;
			END IF;
		END
		$$;
		GRANT USAGE ON SCHEMA public TO goroute_baseline_verify_nocreate;
		GRANT SELECT ON ALL TABLES IN SCHEMA public TO goroute_baseline_verify_nocreate;
	`); err != nil {
		t.Skipf("skipping restricted-role fallback test (role creation unavailable): %v", err)
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `
			REVOKE ALL ON ALL TABLES IN SCHEMA public FROM goroute_baseline_verify_nocreate;
			REVOKE ALL ON SCHEMA public FROM goroute_baseline_verify_nocreate;
			DROP ROLE IF EXISTS goroute_baseline_verify_nocreate;
		`)
	})

	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin tx: %v", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if _, err := tx.Exec(ctx, `SET LOCAL ROLE `+restrictedRole); err != nil {
		t.Fatalf("set local role: %v", err)
	}
	mode, err := verifyBaselineEquivalence(ctx, tx, baselineBytes)
	if err != nil {
		t.Fatalf("verifyBaselineEquivalence under restricted role failed: %v", err)
	}
	if mode != verificationModeStaticManifest {
		t.Fatalf("expected verification mode %q under SQLSTATE 42501, got %q", verificationModeStaticManifest, mode)
	}
}
