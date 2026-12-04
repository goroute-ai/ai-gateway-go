package storage

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPostgres_MigrationChecksumDriftAndDryRun(t *testing.T) {
	ctx := context.Background()
	pool, err := NewPostgresPool(ctx, livePostgresDSN())
	if err != nil {
		if os.Getenv("GATEWAY_REQUIRE_LIVE_DEPS") == "1" {
			t.Fatalf("GATEWAY_REQUIRE_LIVE_DEPS=1 set, but PostgreSQL unreachable: %v", err)
		}
		t.Skipf("skipping live PostgreSQL checksum drift test: %v", err)
	}
	defer pool.Close()

	dir := t.TempDir()
	upName := "990001_issue251_checksum_drift.up.sql"
	tableName := "issue251_checksum_drift_probe"
	upSQL := "CREATE TABLE IF NOT EXISTS " + tableName + " (id INT PRIMARY KEY);\n"
	if err := os.WriteFile(filepath.Join(dir, upName), []byte(upSQL), 0o600); err != nil {
		t.Fatalf("write migration: %v", err)
	}
	cleanup := func() {
		_, _ = pool.Exec(ctx, "DROP TABLE IF EXISTS "+tableName)
		_, _ = pool.Exec(ctx, `DELETE FROM schema_migrations WHERE filename = $1`, upName)
	}
	cleanup()
	t.Cleanup(cleanup)

	if err := RunMigrationsDirWithOptions(ctx, pool, dir, MigrationOptions{}); err != nil {
		t.Fatalf("initial migration: %v", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE schema_migrations SET checksum = 'tampered' WHERE filename = $1`, upName); err != nil {
		t.Fatalf("tamper checksum: %v", err)
	}
	if err := RunMigrationsDirWithOptions(ctx, pool, dir, MigrationOptions{}); err == nil {
		t.Fatal("expected startup migration to fail fast on checksum drift")
	} else if !strings.Contains(err.Error(), "migration drift detected") {
		t.Fatalf("expected explicit drift error, got %v", err)
	}

	// Restore a correct checksum, then verify dry-run does not apply a pending migration.
	if _, err := pool.Exec(ctx, `DELETE FROM schema_migrations WHERE filename = $1`, upName); err != nil {
		t.Fatalf("delete checksum row: %v", err)
	}
	dryRunDir := t.TempDir()
	dryRunName := "990002_issue251_checksum_dry_run.up.sql"
	dryRunTable := "issue251_checksum_dry_run_probe"
	dryRunSQL := "CREATE TABLE IF NOT EXISTS " + dryRunTable + " (id INT PRIMARY KEY);\n"
	if err := os.WriteFile(filepath.Join(dryRunDir, dryRunName), []byte(dryRunSQL), 0o600); err != nil {
		t.Fatalf("write dry-run migration: %v", err)
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), "DROP TABLE IF EXISTS "+dryRunTable)
		_, _ = pool.Exec(context.Background(), `DELETE FROM schema_migrations WHERE filename = $1`, dryRunName)
	})

	deadlineCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err := RunMigrationsDirWithOptions(deadlineCtx, pool, dryRunDir, MigrationOptions{DryRun: true}); err != nil {
		t.Fatalf("dry-run: %v", err)
	}
	var exists bool
	if err := pool.QueryRow(ctx, `SELECT to_regclass($1) IS NOT NULL`, dryRunTable).Scan(&exists); err != nil {
		t.Fatalf("check dry-run table: %v", err)
	}
	if exists {
		t.Fatal("expected dry-run to avoid applying pending migration SQL")
	}
}
