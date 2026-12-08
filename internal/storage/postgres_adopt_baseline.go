package storage

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	publicSchemaName                   = "public"
	outboxCapacityGaugesTable          = "outbox_capacity_gauges"
	requiredLegacyV040Migration        = "0057_pricing_uniqueness_and_ledger_indexes.up.sql"
	legacyOutboxShardBridgeMigration   = "0058_outbox_capacity_gauge_shards.up.sql"
	verificationModeReferenceSchema    = "reference_schema_diff"
	verificationModeStaticManifest     = "static_manifest"
	pgSQLStateInsufficientPrivilege    = "42501"
	baselineVerifySavepointName        = "sp_baseline_verify"
	outboxCapacityGaugeExpectedShards  = 16
	outboxCapacityGaugeMaxShardIndex   = 15
	mcpRuntimeSettingsDefaultRowID     = "default"
	baselineVerifySchemaPrefix         = "_goroute_baseline_verify_"
	baselineVerifySchemaRandomByteSize = 8
)

var (
	// ErrBaselineAdoptRequiresLegacySchema is returned when baseline adoption is
	// invoked against a fresh database without existing legacy migration rows.
	ErrBaselineAdoptRequiresLegacySchema = errors.New("baseline adoption requires an existing legacy schema_migrations history")

	// ErrBaselineAdoptUnsupportedLegacyVersion is returned when a legacy database
	// has not applied the final v0.4.0 migration prerequisite before cutover.
	ErrBaselineAdoptUnsupportedLegacyVersion = errors.New("legacy schema has not reached the required v0.4.0 prerequisite migration")

	// ErrBaselineSchemaMismatch is returned when a live database fails structural
	// or seed equivalence verification against the consolidated baseline schema.
	ErrBaselineSchemaMismatch = errors.New("live schema does not match consolidated baseline")
)

// AdoptBaselineOptions controls consolidated baseline adoption behavior.
type AdoptBaselineOptions struct {
	// DryRun validates schema equivalence and any required outbox sharding bridge
	// inside a rolled-back transaction without persisting database changes.
	DryRun bool
}

// AdoptBaselineReport summarizes the outcome of a baseline adoption run.
type AdoptBaselineReport struct {
	AlreadyConsolidated     bool
	AppliedOutboxShardDelta bool
	ReplacedLegacyRows      int
	BaselineChecksum        string
	VerificationMode        string
}

const outboxGaugeShardBridgeDDL = `
ALTER TABLE outbox_capacity_gauges
    ADD COLUMN IF NOT EXISTS shard_id SMALLINT NOT NULL DEFAULT 0
    CHECK (shard_id >= 0 AND shard_id < 16);

ALTER TABLE outbox_capacity_gauges
    DROP CONSTRAINT IF EXISTS outbox_capacity_gauges_pkey;

ALTER TABLE outbox_capacity_gauges
    ADD PRIMARY KEY (outbox_name, shard_id);

INSERT INTO outbox_capacity_gauges (outbox_name, shard_id, pending_count)
SELECT o.name, s, 0
FROM (VALUES ('spend'), ('audit_siem')) AS o(name)
CROSS JOIN generate_series(0, 15) AS s
ON CONFLICT (outbox_name, shard_id) DO NOTHING;

ALTER TABLE spend_event_outbox
    ADD COLUMN IF NOT EXISTS gauge_shard SMALLINT NOT NULL DEFAULT 0
    CHECK (gauge_shard >= 0 AND gauge_shard < 16);

ALTER TABLE audit_siem_outbox
    ADD COLUMN IF NOT EXISTS gauge_shard SMALLINT NOT NULL DEFAULT 0
    CHECK (gauge_shard >= 0 AND gauge_shard < 16);
`

var deprecatedLegacyTables = []string{
	"user_credentials",
	"guardrail_bindings",
	"tool_policies",
	"daily_guardrail_metrics",
	"daily_guardrail_usage_units",
	"spend_log_guardrails",
}

var requiredBaselineIndexes = []string{
	"idx_users_org_lower_email",
	"idx_users_org_issuer_subject",
	"idx_users_org_scim_external_id",
	"idx_audit_logs_org_created_id",
	"idx_audit_logs_created_at_retention",
	"idx_spend_logs_created_at_retention",
	"idx_spend_logs_org_created_summary",
	"idx_batches_claimable",
}

type requiredConstraintSpec struct {
	table      string
	constraint string
}

var requiredBaselineConstraints = []requiredConstraintSpec{
	{table: "model_pricing_history", constraint: "uq_model_pricing_history_model_version"},
}

type baselineColumnSpec struct {
	udtName    string
	isNullable bool
}

type baselineSchemaSnapshot struct {
	tables      map[string]struct{}
	columns     map[string]map[string]baselineColumnSpec
	primaryKeys map[string][]string
	indexes     map[string]struct{}
	constraints map[string]map[string]struct{}
}

// AdoptBaselineDir verifies an existing pre-consolidation PostgreSQL database
// against the consolidated baseline in dir and atomically adopts it.
func AdoptBaselineDir(ctx context.Context, pool *pgxpool.Pool, dir string, opts AdoptBaselineOptions) (AdoptBaselineReport, error) {
	cleanDir := filepath.Clean(dir)
	entries, err := os.ReadDir(cleanDir)
	if err != nil {
		return AdoptBaselineReport{}, fmt.Errorf("read migrations dir %s: %w", dir, err)
	}
	var upNames []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".up.sql") {
			upNames = append(upNames, e.Name())
		}
	}
	sort.Strings(upNames)
	sqlBytes, err := fs.ReadFile(os.DirFS(cleanDir), consolidatedBaselineMigration)
	if err != nil {
		return AdoptBaselineReport{}, fmt.Errorf("read baseline migration %s: %w", filepath.Join(cleanDir, consolidatedBaselineMigration), err)
	}
	return adoptBaselineSQL(ctx, pool, sqlBytes, upNames, opts)
}

// AdoptBaselineFS verifies an existing pre-consolidation PostgreSQL database
// against the consolidated baseline in fsys and atomically adopts it.
func AdoptBaselineFS(ctx context.Context, pool *pgxpool.Pool, fsys fs.FS, opts AdoptBaselineOptions) (AdoptBaselineReport, error) {
	if fsys == nil {
		return AdoptBaselineReport{}, errors.New("migrations filesystem is nil")
	}
	entries, err := fs.ReadDir(fsys, ".")
	if err != nil {
		return AdoptBaselineReport{}, fmt.Errorf("read embedded migrations fs: %w", err)
	}
	var upNames []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".up.sql") {
			upNames = append(upNames, e.Name())
		}
	}
	sort.Strings(upNames)
	sqlBytes, err := fs.ReadFile(fsys, consolidatedBaselineMigration)
	if err != nil {
		return AdoptBaselineReport{}, fmt.Errorf("read embedded baseline migration %s: %w", consolidatedBaselineMigration, err)
	}
	return adoptBaselineSQL(ctx, pool, sqlBytes, upNames, opts)
}

// AdoptBaselineDirOrFS adopts the consolidated baseline from on-disk dir when
// present, falling back to embedded fallback when dir does not exist on disk.
func AdoptBaselineDirOrFS(ctx context.Context, pool *pgxpool.Pool, dir string, fallback fs.FS, opts AdoptBaselineOptions) (AdoptBaselineReport, error) {
	if strings.TrimSpace(dir) != "" {
		info, err := os.Stat(dir)
		if err == nil && info.IsDir() {
			return AdoptBaselineDir(ctx, pool, dir, opts)
		}
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return AdoptBaselineReport{}, fmt.Errorf("stat migrations dir %s: %w", dir, err)
		}
	}
	if fallback == nil {
		return AdoptBaselineReport{}, fmt.Errorf("migrations dir %s not found: %w", dir, os.ErrNotExist)
	}
	return AdoptBaselineFS(ctx, pool, fallback, opts)
}

func adoptBaselineSQL(ctx context.Context, pool *pgxpool.Pool, baselineSQL []byte, targetUpFilenames []string, opts AdoptBaselineOptions) (AdoptBaselineReport, error) {
	var report AdoptBaselineReport
	err := withMigrationAdvisoryLock(ctx, pool, func(conn *pgxpool.Conn) error {
		tx, txErr := conn.Begin(ctx)
		if txErr != nil {
			return fmt.Errorf("begin baseline adoption tx: %w", txErr)
		}
		defer func() { _ = tx.Rollback(ctx) }()

		var runErr error
		report, runErr = runBaselineAdoptionTx(ctx, tx, baselineSQL, targetUpFilenames, opts)
		if runErr != nil {
			return runErr
		}
		if opts.DryRun {
			if rbErr := tx.Rollback(ctx); rbErr != nil && !errors.Is(rbErr, pgx.ErrTxClosed) {
				return fmt.Errorf("rollback dry-run baseline adoption tx: %w", rbErr)
			}
			return nil
		}
		if commitErr := tx.Commit(ctx); commitErr != nil {
			return fmt.Errorf("commit baseline adoption tx: %w", commitErr)
		}
		return nil
	})
	if err != nil {
		return AdoptBaselineReport{}, err
	}
	return report, nil
}

func runBaselineAdoptionTx(ctx context.Context, tx pgx.Tx, baselineSQL []byte, targetUpFilenames []string, opts AdoptBaselineOptions) (AdoptBaselineReport, error) {
	baselineChecksum := migrationChecksum(baselineSQL)
	report := AdoptBaselineReport{BaselineChecksum: baselineChecksum}

	applied, state, err := loadAppliedMigrationsTx(ctx, tx)
	if err != nil {
		return AdoptBaselineReport{}, err
	}
	if !state.exists || len(applied) == 0 {
		return AdoptBaselineReport{}, fmt.Errorf("%w: run normal `gateway migrate` for a fresh database", ErrBaselineAdoptRequiresLegacySchema)
	}

	alreadyConsolidated, needsBackfill, legacyCount, err := classifyAppliedMigrations(applied, targetUpFilenames, baselineChecksum)
	if err != nil {
		return AdoptBaselineReport{}, err
	}
	if alreadyConsolidated {
		if needsBackfill && !opts.DryRun {
			if err := ensureChecksumColumnAndBackfillTx(ctx, tx, state.hasChecksum, baselineChecksum); err != nil {
				return AdoptBaselineReport{}, err
			}
		}
		report.AlreadyConsolidated = true
		return report, nil
	}

	if _, hasV040 := applied[requiredLegacyV040Migration]; !hasV040 {
		return AdoptBaselineReport{}, fmt.Errorf(
			"%w: %s is absent from schema_migrations; complete upgrading to v0.4.0 before adopting %s",
			ErrBaselineAdoptUnsupportedLegacyVersion,
			requiredLegacyV040Migration,
			consolidatedBaselineMigration,
		)
	}

	appliedDelta, err := applyOutboxShardBridgeIfNeeded(ctx, tx, applied)
	if err != nil {
		return AdoptBaselineReport{}, err
	}
	report.AppliedOutboxShardDelta = appliedDelta

	mode, err := verifyBaselineEquivalence(ctx, tx, baselineSQL)
	if err != nil {
		return AdoptBaselineReport{}, err
	}
	report.VerificationMode = mode
	report.ReplacedLegacyRows = legacyCount

	if !opts.DryRun {
		if err := rewriteSchemaMigrationsBaselineTx(ctx, tx, baselineChecksum, state.hasChecksum); err != nil {
			return AdoptBaselineReport{}, err
		}
	}
	return report, nil
}

func loadAppliedMigrationsTx(ctx context.Context, tx pgx.Tx) (map[string]string, migrationTableState, error) {
	state, err := inspectSchemaMigrationsTable(ctx, tx)
	if err != nil {
		return nil, migrationTableState{}, err
	}
	if !state.exists {
		return nil, state, nil
	}

	query := `SELECT filename, ''::text FROM schema_migrations ORDER BY filename ASC`
	if state.hasChecksum {
		query = `SELECT filename, checksum FROM schema_migrations ORDER BY filename ASC`
	}
	rows, err := tx.Query(ctx, query)
	if err != nil {
		return nil, state, fmt.Errorf("list applied schema migrations: %w", err)
	}
	defer rows.Close()

	applied := make(map[string]string)
	for rows.Next() {
		var filename, checksum string
		if scanErr := rows.Scan(&filename, &checksum); scanErr != nil {
			return nil, state, fmt.Errorf("scan applied schema migration: %w", scanErr)
		}
		applied[filename] = checksum
	}
	if err := rows.Err(); err != nil {
		return nil, state, fmt.Errorf("iterate applied schema migrations: %w", err)
	}
	return applied, state, nil
}

func classifyAppliedMigrations(applied map[string]string, targetUpFilenames []string, baselineChecksum string) (bool, bool, int, error) {
	targetSet := make(map[string]struct{}, len(targetUpFilenames)+1)
	targetSet[consolidatedBaselineMigration] = struct{}{}
	for _, name := range targetUpFilenames {
		targetSet[name] = struct{}{}
	}

	unrecognizedLegacy := 0
	nonBaselineRows := 0
	for name := range applied {
		if name != consolidatedBaselineMigration {
			nonBaselineRows++
		}
		if _, known := targetSet[name]; !known {
			unrecognizedLegacy++
		}
	}

	storedChecksum, hasBaseline := applied[consolidatedBaselineMigration]
	if !hasBaseline {
		return false, false, nonBaselineRows, nil
	}

	trimmed := strings.TrimSpace(storedChecksum)
	if trimmed != "" && trimmed != baselineChecksum {
		return false, false, 0, fmt.Errorf(
			"migration drift detected for %s: stored checksum %s does not match embedded checksum %s",
			consolidatedBaselineMigration,
			storedChecksum,
			baselineChecksum,
		)
	}
	if unrecognizedLegacy == 0 {
		return true, trimmed == "", 0, nil
	}
	return false, false, nonBaselineRows, nil
}

func ensureChecksumColumnAndBackfillTx(ctx context.Context, tx pgx.Tx, hasChecksum bool, baselineChecksum string) error {
	if !hasChecksum {
		if _, err := tx.Exec(ctx, `ALTER TABLE schema_migrations ADD COLUMN IF NOT EXISTS checksum TEXT NOT NULL DEFAULT ''`); err != nil {
			return fmt.Errorf("ensure schema_migrations checksum column: %w", err)
		}
	}
	if _, err := tx.Exec(ctx, `UPDATE schema_migrations SET checksum = $1 WHERE filename = $2 AND checksum = ''`, baselineChecksum, consolidatedBaselineMigration); err != nil {
		return fmt.Errorf("backfill baseline checksum: %w", err)
	}
	return nil
}

func applyOutboxShardBridgeIfNeeded(ctx context.Context, tx pgx.Tx, applied map[string]string) (bool, error) {
	if _, recorded := applied[legacyOutboxShardBridgeMigration]; recorded {
		return false, nil
	}

	var hasShardID bool
	if err := tx.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1
			FROM information_schema.columns
			WHERE table_schema = $1
			  AND table_name = $2
			  AND column_name = 'shard_id'
		)
	`, publicSchemaName, outboxCapacityGaugesTable).Scan(&hasShardID); err != nil {
		return false, fmt.Errorf("check outbox_capacity_gauges.shard_id column: %w", err)
	}
	if hasShardID {
		return false, nil
	}

	var requiredTablesPresent int
	if err := tx.QueryRow(ctx, `
		SELECT COUNT(*)
		FROM information_schema.tables
		WHERE table_schema = $1
		  AND table_type = 'BASE TABLE'
		  AND table_name IN ('outbox_capacity_gauges', 'spend_event_outbox', 'audit_siem_outbox')
	`, publicSchemaName).Scan(&requiredTablesPresent); err != nil {
		return false, fmt.Errorf("check outbox tables before shard bridge: %w", err)
	}
	if requiredTablesPresent != 3 {
		// Defer missing-table reporting to schema equivalence verification so
		// callers receive a structured ErrBaselineSchemaMismatch error.
		return false, nil
	}

	if _, err := tx.Exec(ctx, outboxGaugeShardBridgeDDL); err != nil {
		return false, fmt.Errorf("apply outbox capacity gauge sharding bridge: %w", err)
	}
	return true, nil
}

func verifyBaselineEquivalence(ctx context.Context, tx pgx.Tx, baselineSQL []byte) (string, error) {
	expected, usedRefSchema, err := captureReferenceBaselineSnapshot(ctx, tx, baselineSQL)
	if err != nil {
		return "", err
	}
	mode := verificationModeReferenceSchema
	if !usedRefSchema {
		expected = buildStaticBaselineSnapshot()
		mode = verificationModeStaticManifest
	}

	live, err := introspectBaselineSchema(ctx, tx, publicSchemaName)
	if err != nil {
		return "", fmt.Errorf("introspect live public schema: %w", err)
	}

	discrepancies := compareBaselineSnapshots(live, expected)
	seedDiscrepancies, err := verifyBaselineOperationalSeeds(ctx, tx, live)
	if err != nil {
		return "", err
	}
	discrepancies = append(discrepancies, seedDiscrepancies...)
	if len(discrepancies) > 0 {
		return "", fmt.Errorf(
			"%w (%s; %d discrepancies): %s",
			ErrBaselineSchemaMismatch,
			mode,
			len(discrepancies),
			strings.Join(discrepancies, "; "),
		)
	}
	return mode, nil
}

func captureReferenceBaselineSnapshot(ctx context.Context, tx pgx.Tx, baselineSQL []byte) (*baselineSchemaSnapshot, bool, error) {
	refSchema, err := randomVerifySchemaName()
	if err != nil {
		return nil, false, err
	}
	if _, err := tx.Exec(ctx, `SAVEPOINT `+baselineVerifySavepointName); err != nil {
		return nil, false, fmt.Errorf("create baseline verify savepoint: %w", err)
	}
	released := false
	defer func() {
		if !released {
			_, _ = tx.Exec(ctx, `ROLLBACK TO SAVEPOINT `+baselineVerifySavepointName)
			_, _ = tx.Exec(ctx, `RELEASE SAVEPOINT `+baselineVerifySavepointName)
		}
	}()

	quotedSchema := pgx.Identifier{refSchema}.Sanitize()
	if _, err := tx.Exec(ctx, `CREATE SCHEMA `+quotedSchema); err != nil {
		if isPGInsufficientPrivilege(err) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("create baseline verification schema: %w", err)
	}
	// Exclude public from search_path so CREATE TABLE IF NOT EXISTS creates every
	// reference table inside the isolated verification schema.
	if _, err := tx.Exec(ctx, `SELECT set_config('search_path', $1, true)`, refSchema); err != nil {
		return nil, false, fmt.Errorf("set verification search_path: %w", err)
	}
	if _, err := tx.Exec(ctx, string(baselineSQL)); err != nil {
		return nil, false, fmt.Errorf("execute baseline SQL in verification schema: %w", err)
	}
	refSnap, err := introspectBaselineSchema(ctx, tx, refSchema)
	if err != nil {
		return nil, false, fmt.Errorf("introspect baseline verification schema: %w", err)
	}
	if _, err := tx.Exec(ctx, `ROLLBACK TO SAVEPOINT `+baselineVerifySavepointName); err != nil {
		return nil, false, fmt.Errorf("rollback baseline verify savepoint: %w", err)
	}
	if _, err := tx.Exec(ctx, `RELEASE SAVEPOINT `+baselineVerifySavepointName); err != nil {
		return nil, false, fmt.Errorf("release baseline verify savepoint: %w", err)
	}
	released = true
	return refSnap, true, nil
}

func randomVerifySchemaName() (string, error) {
	buf := make([]byte, baselineVerifySchemaRandomByteSize)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate verification schema suffix: %w", err)
	}
	return baselineVerifySchemaPrefix + hex.EncodeToString(buf), nil
}

func isPGInsufficientPrivilege(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == pgSQLStateInsufficientPrivilege
}

func introspectBaselineSchema(ctx context.Context, tx pgx.Tx, schemaName string) (*baselineSchemaSnapshot, error) {
	tables, err := querySchemaTables(ctx, tx, schemaName)
	if err != nil {
		return nil, err
	}
	columns, err := querySchemaColumns(ctx, tx, schemaName)
	if err != nil {
		return nil, err
	}
	primaryKeys, err := querySchemaPrimaryKeys(ctx, tx, schemaName)
	if err != nil {
		return nil, err
	}
	indexes, err := querySchemaIndexes(ctx, tx, schemaName)
	if err != nil {
		return nil, err
	}
	constraints, err := querySchemaConstraints(ctx, tx, schemaName)
	if err != nil {
		return nil, err
	}
	return &baselineSchemaSnapshot{
		tables:      tables,
		columns:     columns,
		primaryKeys: primaryKeys,
		indexes:     indexes,
		constraints: constraints,
	}, nil
}

func querySchemaStringSet(ctx context.Context, tx pgx.Tx, query, schemaName, what string) (map[string]struct{}, error) {
	rows, err := tx.Query(ctx, query, schemaName)
	if err != nil {
		return nil, fmt.Errorf("query %s in schema %s: %w", what, schemaName, err)
	}
	defer rows.Close()

	values := make(map[string]struct{})
	for rows.Next() {
		var name string
		if scanErr := rows.Scan(&name); scanErr != nil {
			return nil, fmt.Errorf("scan %s in schema %s: %w", what, schemaName, scanErr)
		}
		values[name] = struct{}{}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate %s in schema %s: %w", what, schemaName, err)
	}
	return values, nil
}

func querySchemaTables(ctx context.Context, tx pgx.Tx, schemaName string) (map[string]struct{}, error) {
	return querySchemaStringSet(ctx, tx, `
		SELECT table_name
		FROM information_schema.tables
		WHERE table_schema = $1
		  AND table_type = 'BASE TABLE'
		  AND table_name <> 'schema_migrations'
		ORDER BY table_name ASC
	`, schemaName, "tables")
}

func querySchemaColumns(ctx context.Context, tx pgx.Tx, schemaName string) (map[string]map[string]baselineColumnSpec, error) {
	rows, err := tx.Query(ctx, `
		SELECT table_name, column_name, udt_name, is_nullable
		FROM information_schema.columns
		WHERE table_schema = $1
		  AND table_name <> 'schema_migrations'
		ORDER BY table_name ASC, column_name ASC
	`, schemaName)
	if err != nil {
		return nil, fmt.Errorf("query columns in schema %s: %w", schemaName, err)
	}
	defer rows.Close()

	columns := make(map[string]map[string]baselineColumnSpec)
	for rows.Next() {
		var tableName, colName, udtName, isNullable string
		if scanErr := rows.Scan(&tableName, &colName, &udtName, &isNullable); scanErr != nil {
			return nil, fmt.Errorf("scan column in schema %s: %w", schemaName, scanErr)
		}
		if columns[tableName] == nil {
			columns[tableName] = make(map[string]baselineColumnSpec)
		}
		columns[tableName][colName] = baselineColumnSpec{
			udtName:    udtName,
			isNullable: isNullable == "YES",
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate columns in schema %s: %w", schemaName, err)
	}
	return columns, nil
}

func querySchemaPrimaryKeys(ctx context.Context, tx pgx.Tx, schemaName string) (map[string][]string, error) {
	rows, err := tx.Query(ctx, `
		SELECT c.relname, a.attname
		FROM pg_constraint con
		JOIN pg_class c ON c.oid = con.conrelid
		JOIN pg_namespace n ON n.oid = c.relnamespace
		JOIN LATERAL unnest(con.conkey) WITH ORDINALITY AS k(attnum, ord) ON TRUE
		JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum = k.attnum
		WHERE n.nspname = $1
		  AND con.contype = 'p'
		  AND c.relname <> 'schema_migrations'
		ORDER BY c.relname ASC, k.ord ASC
	`, schemaName)
	if err != nil {
		return nil, fmt.Errorf("query primary keys in schema %s: %w", schemaName, err)
	}
	defer rows.Close()

	pks := make(map[string][]string)
	for rows.Next() {
		var tableName, colName string
		if scanErr := rows.Scan(&tableName, &colName); scanErr != nil {
			return nil, fmt.Errorf("scan primary key in schema %s: %w", schemaName, scanErr)
		}
		pks[tableName] = append(pks[tableName], colName)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate primary keys in schema %s: %w", schemaName, err)
	}
	return pks, nil
}

func querySchemaIndexes(ctx context.Context, tx pgx.Tx, schemaName string) (map[string]struct{}, error) {
	return querySchemaStringSet(ctx, tx, `
		SELECT indexname
		FROM pg_indexes
		WHERE schemaname = $1
	`, schemaName, "indexes")
}

func querySchemaConstraints(ctx context.Context, tx pgx.Tx, schemaName string) (map[string]map[string]struct{}, error) {
	rows, err := tx.Query(ctx, `
		SELECT c.relname, con.conname
		FROM pg_constraint con
		JOIN pg_class c ON c.oid = con.conrelid
		JOIN pg_namespace n ON n.oid = c.relnamespace
		WHERE n.nspname = $1
		  AND c.relname <> 'schema_migrations'
	`, schemaName)
	if err != nil {
		return nil, fmt.Errorf("query constraints in schema %s: %w", schemaName, err)
	}
	defer rows.Close()

	constraints := make(map[string]map[string]struct{})
	for rows.Next() {
		var tableName, conName string
		if scanErr := rows.Scan(&tableName, &conName); scanErr != nil {
			return nil, fmt.Errorf("scan constraint in schema %s: %w", schemaName, scanErr)
		}
		if constraints[tableName] == nil {
			constraints[tableName] = make(map[string]struct{})
		}
		constraints[tableName][conName] = struct{}{}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate constraints in schema %s: %w", schemaName, err)
	}
	return constraints, nil
}

func compareBaselineSnapshots(live, expected *baselineSchemaSnapshot) []string {
	var diffs []string

	expectedTables := sortedMapKeys(expected.tables)
	for _, tbl := range expectedTables {
		if _, ok := live.tables[tbl]; !ok {
			diffs = append(diffs, "missing table "+tbl)
			continue
		}
		diffs = append(diffs, compareTableColumns(tbl, live.columns[tbl], expected.columns[tbl])...)
		if !slices.Equal(live.primaryKeys[tbl], expected.primaryKeys[tbl]) {
			diffs = append(diffs, fmt.Sprintf("primary key mismatch on %s: live=%v expected=%v", tbl, live.primaryKeys[tbl], expected.primaryKeys[tbl]))
		}
	}

	for _, removed := range deprecatedLegacyTables {
		if _, exists := live.tables[removed]; exists {
			diffs = append(diffs, "deprecated table still present: "+removed)
		}
	}

	for _, idx := range requiredBaselineIndexes {
		if _, ok := live.indexes[idx]; !ok {
			diffs = append(diffs, "missing required index "+idx)
		}
	}

	for _, rc := range requiredBaselineConstraints {
		if _, ok := live.constraints[rc.table][rc.constraint]; !ok {
			diffs = append(diffs, fmt.Sprintf("missing required constraint %s on %s", rc.constraint, rc.table))
		}
	}

	return diffs
}

func compareTableColumns(table string, liveCols, expectedCols map[string]baselineColumnSpec) []string {
	var diffs []string
	colNames := make([]string, 0, len(expectedCols))
	for name := range expectedCols {
		colNames = append(colNames, name)
	}
	sort.Strings(colNames)

	for _, col := range colNames {
		exp := expectedCols[col]
		got, ok := liveCols[col]
		if !ok {
			diffs = append(diffs, fmt.Sprintf("missing column %s.%s", table, col))
			continue
		}
		if got.udtName != exp.udtName {
			diffs = append(diffs, fmt.Sprintf("column type mismatch %s.%s: live=%s expected=%s", table, col, got.udtName, exp.udtName))
		}
		if got.isNullable != exp.isNullable {
			diffs = append(diffs, fmt.Sprintf("column nullability mismatch %s.%s: live_nullable=%t expected_nullable=%t", table, col, got.isNullable, exp.isNullable))
		}
	}
	return diffs
}

func verifyBaselineOperationalSeeds(ctx context.Context, tx pgx.Tx, live *baselineSchemaSnapshot) ([]string, error) {
	var diffs []string

	if _, hasGauges := live.tables[outboxCapacityGaugesTable]; hasGauges {
		if _, hasShardID := live.columns[outboxCapacityGaugesTable]["shard_id"]; hasShardID {
			for _, outboxName := range []string{"spend", "audit_siem"} {
				var shardCount int
				if err := tx.QueryRow(ctx, `
					SELECT COUNT(DISTINCT shard_id)
					FROM public.outbox_capacity_gauges
					WHERE outbox_name = $1
					  AND shard_id BETWEEN 0 AND $2
				`, outboxName, outboxCapacityGaugeMaxShardIndex).Scan(&shardCount); err != nil {
					return nil, fmt.Errorf("verify outbox_capacity_gauges seed rows for %s: %w", outboxName, err)
				}
				if shardCount != outboxCapacityGaugeExpectedShards {
					diffs = append(diffs, fmt.Sprintf("outbox_capacity_gauges missing shards for %s: have %d of %d", outboxName, shardCount, outboxCapacityGaugeExpectedShards))
				}
			}
		}
	}

	if _, hasMCPSettings := live.tables["mcp_runtime_settings"]; hasMCPSettings {
		var hasDefault bool
		if err := tx.QueryRow(ctx, `
			SELECT EXISTS (
				SELECT 1
				FROM public.mcp_runtime_settings
				WHERE id = $1
			)
		`, mcpRuntimeSettingsDefaultRowID).Scan(&hasDefault); err != nil {
			return nil, fmt.Errorf("verify mcp_runtime_settings default seed row: %w", err)
		}
		if !hasDefault {
			diffs = append(diffs, "missing mcp_runtime_settings default seed row")
		}
	}

	return diffs, nil
}

func rewriteSchemaMigrationsBaselineTx(ctx context.Context, tx pgx.Tx, baselineChecksum string, hasChecksum bool) error {
	if !hasChecksum {
		if _, err := tx.Exec(ctx, `ALTER TABLE schema_migrations ADD COLUMN IF NOT EXISTS checksum TEXT NOT NULL DEFAULT ''`); err != nil {
			return fmt.Errorf("ensure schema_migrations checksum column: %w", err)
		}
	}
	if _, err := tx.Exec(ctx, `DELETE FROM schema_migrations WHERE filename <> $1`, consolidatedBaselineMigration); err != nil {
		return fmt.Errorf("remove legacy schema_migrations rows: %w", err)
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO schema_migrations (filename, checksum)
		VALUES ($1, $2)
		ON CONFLICT (filename) DO UPDATE SET checksum = EXCLUDED.checksum
	`, consolidatedBaselineMigration, baselineChecksum); err != nil {
		return fmt.Errorf("record consolidated baseline in schema_migrations: %w", err)
	}
	return nil
}

func sortedMapKeys(m map[string]struct{}) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

type staticBaselineTableSpec struct {
	pk   string
	cols string
}

// baselineStaticManifest encodes the deterministic fallback catalog for
// consolidated baseline verification when the database role lacks CREATE SCHEMA
// privilege (PostgreSQL SQLSTATE 42501). Its parity against 0001_initial_schema.up.sql
// is locked by live PostgreSQL tests.
var baselineStaticManifest = map[string]staticBaselineTableSpec{
	"organizations":                 {pk: "id", cols: "id:varchar:0,name:varchar:0,slug:varchar:0,max_budget_micros:int8:0,spent_micros:int8:0,budget_reset_period:varchar:0,budget_reset_at:timestamptz:1,rpm_limit:int4:0,tpm_limit:int4:0,is_active:bool:0,metadata:jsonb:0,created_at:timestamptz:0,updated_at:timestamptz:0,max_concurrent_requests:int4:0,batch_enqueued_token_limit:int8:0,soft_budget_micros:int8:0,throttle_on_budget_exceeded:bool:0,budget_fallbacks:jsonb:0,temp_budget_increase_micros:int8:0,temp_budget_expires_at:timestamptz:1,self_serve_budget_policy:varchar:0,max_iterations:int4:0,max_budget_per_session_micros:int8:0,enforce_guaranteed_throughput:bool:0,developer_self_serve_keys:bool:0,key_expiry_alert_days:_int4:0,lifecycle_webhook_url:text:0"},
	"teams":                         {pk: "id", cols: "id:varchar:0,org_id:varchar:0,name:varchar:0,max_budget_micros:int8:0,spent_micros:int8:0,budget_reset_period:varchar:0,budget_reset_at:timestamptz:1,rpm_limit:int4:0,tpm_limit:int4:0,allowed_models:_text:0,is_active:bool:0,created_at:timestamptz:0,updated_at:timestamptz:0,allowed_mcp_servers:_text:1,allowed_a2a_agents:_text:1,allowed_client_apps:_text:1,max_concurrent_requests:int4:0,batch_enqueued_token_limit:int8:0,soft_budget_micros:int8:0,throttle_on_budget_exceeded:bool:0,budget_fallbacks:jsonb:0,temp_budget_increase_micros:int8:0,temp_budget_expires_at:timestamptz:1,mcp_rpm_limit:int4:0,max_iterations:int4:0,max_budget_per_session_micros:int8:0,enforce_guaranteed_throughput:bool:0,default_member_max_budget_micros:int8:0,default_member_rpm_limit:int4:0,default_member_tpm_limit:int4:0,default_member_allowed_models:_text:0,team_member_permissions:_text:0,min_priority_rank:int4:0,allowed_routing_tags:_text:0,allowed_deployments:_text:0,allowed_mcp_tools:_text:1,allowed_mcp_toolsets:_text:1"},
	"users":                         {pk: "id", cols: "id:varchar:0,org_id:varchar:0,team_id:varchar:1,email:varchar:0,name:varchar:0,role:varchar:0,oidc_subject:varchar:1,is_active:bool:0,created_at:timestamptz:0,updated_at:timestamptz:0,rpm_limit:int4:0,tpm_limit:int4:0,max_concurrent_requests:int4:0,max_budget_micros:int8:0,spent_micros:int8:0,budget_reset_period:varchar:0,budget_reset_at:timestamptz:1,batch_enqueued_token_limit:int8:0,soft_budget_micros:int8:0,throttle_on_budget_exceeded:bool:0,budget_fallbacks:jsonb:0,scim_external_id:varchar:1,scim_active:bool:0,temp_budget_increase_micros:int8:0,temp_budget_expires_at:timestamptz:1,oidc_issuer:varchar:0"},
	"projects":                      {pk: "id", cols: "id:varchar:0,org_id:varchar:0,team_id:varchar:0,name:varchar:0,description:text:0,max_budget_micros:int8:0,spent_micros:int8:0,rpm_limit:int4:0,tpm_limit:int4:0,allowed_models:_text:0,enforce_project_model_quota:bool:0,is_active:bool:0,created_at:timestamptz:0,updated_at:timestamptz:0,allowed_deployments:_text:0,allowed_routing_tags:_text:0,allowed_mcp_servers:_text:1,allowed_mcp_tools:_text:1,allowed_mcp_toolsets:_text:1,allowed_a2a_agents:_text:1"},
	"team_memberships":              {pk: "id", cols: "id:varchar:0,org_id:varchar:0,team_id:varchar:0,user_id:varchar:0,role:varchar:0,max_budget_micros:int8:0,spent_micros:int8:0,rpm_limit:int4:0,tpm_limit:int4:0,allowed_models:_text:0,created_at:timestamptz:0,updated_at:timestamptz:0"},
	"virtual_keys":                  {pk: "id", cols: "id:varchar:0,key_prefix:varchar:0,key_hash:bpchar:0,name:varchar:0,org_id:varchar:0,team_id:varchar:1,user_id:varchar:1,role:varchar:0,allowed_models:_text:0,allowed_endpoints:_text:0,max_budget_micros:int8:0,spent_micros:int8:0,budget_reset_period:varchar:0,budget_reset_at:timestamptz:1,rpm_limit:int4:0,tpm_limit:int4:0,max_concurrent_requests:int4:0,expires_at:timestamptz:1,is_active:bool:0,metadata:jsonb:0,created_at:timestamptz:0,updated_at:timestamptz:0,allowed_mcp_servers:_text:1,allowed_a2a_agents:_text:1,allowed_client_apps:_text:1,batch_enqueued_token_limit:int8:0,soft_budget_micros:int8:0,throttle_on_budget_exceeded:bool:0,budget_fallbacks:jsonb:0,rotation_interval_sec:int8:0,key_rotation_at:timestamptz:1,key_type:varchar:0,project_id:varchar:1,can_impersonate:bool:0,temp_budget_increase_micros:int8:0,temp_budget_expires_at:timestamptz:1,tags:_text:0,mcp_rpm_limit:int4:0,max_iterations:int4:0,max_budget_per_session_micros:int8:0,staged_key_hash:varchar:1,staged_key_prefix:varchar:1,staged_encrypted_raw_key:text:1,staged_key_dek:text:1,staged_created_at:timestamptz:1,last_rotated_at:timestamptz:1,rotation_count:int4:0,revoked_at:timestamptz:1,revoked_by:varchar:0,expiry_alert_sent_days:_int4:0,min_priority_rank:int4:0,allowed_routing_tags:_text:0,allowed_deployments:_text:0,allowed_mcp_tools:_text:1,allowed_mcp_toolsets:_text:1"},
	"virtual_key_deprecated_hashes": {pk: "key_hash", cols: "key_hash:bpchar:0,virtual_key_id:varchar:0,revoke_at:timestamptz:0,created_at:timestamptz:0"},
	"jwt_key_mappings":              {pk: "id", cols: "id:varchar:0,org_id:varchar:0,issuer:varchar:0,claim_name:varchar:0,claim_value:varchar:0,virtual_key_id:varchar:0,created_at:timestamptz:0"},
	"access_group_rules":            {pk: "id", cols: "id:varchar:0,org_id:varchar:0,name:varchar:0,attribute:varchar:0,operator:varchar:0,value:text:0,allowed_models:_text:0,access_group_id:varchar:0,priority:int4:0,is_active:bool:0,created_at:timestamptz:0,updated_at:timestamptz:0,allowed_mcp_servers:_text:0,allowed_mcp_tools:_text:0,allowed_a2a_agents:_text:0"},
	"end_users":                     {pk: "id", cols: "id:varchar:0,org_id:varchar:0,end_user_id:varchar:0,alias:varchar:0,max_budget_micros:int8:0,spent_micros:int8:0,budget_reset_period:varchar:0,budget_reset_at:timestamptz:1,rpm_limit:int4:0,tpm_limit:int4:0,itpm_limit:int4:0,otpm_limit:int4:0,tpd_limit:int8:0,max_concurrent:int4:0,allowed_models:_text:0,is_active:bool:0,metadata:jsonb:0,created_at:timestamptz:0,updated_at:timestamptz:0"},
	"tags":                          {pk: "id", cols: "id:varchar:0,org_id:varchar:0,tag:varchar:0,description:text:0,max_budget_micros:int8:0,spent_micros:int8:0,budget_reset_period:varchar:0,budget_reset_at:timestamptz:1,rpm_limit:int4:0,tpm_limit:int4:0,itpm_limit:int4:0,otpm_limit:int4:0,tpd_limit:int8:0,max_concurrent:int4:0,allowed_models:_text:0,is_active:bool:0,metadata:jsonb:0,created_at:timestamptz:0,updated_at:timestamptz:0"},
	"operator_sessions":             {pk: "id", cols: "id:varchar:0,user_id:varchar:0,org_id:varchar:0,role:varchar:0,csrf_token:varchar:0,expires_at:timestamptz:0,revoked_at:timestamptz:1,created_at:timestamptz:0,provider_id:varchar:0,encrypted_id_token:text:0,encrypted_id_token_dek:text:0"},
	"auth_invalidation_events":      {pk: "seq", cols: "seq:int8:0,event_type:text:0,entity_id:text:0,key_hash:text:0,org_id:text:0,team_id:text:0,created_at:timestamptz:0"},
	"auth_invalidation_cursors":     {pk: "replica_id", cols: "replica_id:text:0,last_seq:int8:0,updated_at:timestamptz:0"},
	"kek_state":                     {pk: "id", cols: "id:int4:0,active_fingerprint:varchar:0,version:int4:0,rotated_at:timestamptz:0,rotated_by:varchar:0"},
	"audit_logs":                    {pk: "id", cols: "id:varchar:0,org_id:varchar:1,actor_id:varchar:0,action:varchar:0,resource:varchar:0,resource_id:varchar:0,details:jsonb:0,created_at:timestamptz:0,before_value:jsonb:1,after_value:jsonb:1"},
	"global_models":                 {pk: "id", cols: "id:varchar:0,provider:varchar:0,model_name:varchar:0,display_name:varchar:0,max_input_tokens:int4:0,max_output_tokens:int4:0,supports_streaming:bool:0,supports_tools:bool:0,supports_vision:bool:0,supports_reasoning:bool:0,supports_embeddings:bool:0,input_cost_micros_per_1m:int8:0,output_cost_micros_per_1m:int8:0,cached_input_cost_micros_per_1m:int8:0,reasoning_cost_micros_per_1m:int8:0,lifecycle_status:varchar:0,deprecation_date:timestamptz:1,metadata:jsonb:0,discovered_at:timestamptz:0,updated_at:timestamptz:0,pricing_version:int4:0,pricing_status:varchar:0,pricing_provenance_source:varchar:1,pricing_effective_date:varchar:1,capabilities:jsonb:0,supports_inference:bool:0,image_cost_micros_base:int8:1,image_cost_micros_hd:int8:1,audio_stt_cost_micros_per_second:int8:1,audio_tts_cost_micros_per_1k_chars:int8:1,modality_pricing_json:jsonb:1,cache_write_cost_micros_per_1m:int8:0,supported_operations:jsonb:0,quality_tier:int4:0"},
	"model_pricing_history":         {pk: "id", cols: "id:varchar:0,global_model_id:varchar:0,pricing_version:int4:0,input_cost_micros_per_1m:int8:0,output_cost_micros_per_1m:int8:0,cached_input_cost_micros_per_1m:int8:0,reasoning_cost_micros_per_1m:int8:0,changed_by:varchar:0,effective_from:timestamptz:0,pricing_status:varchar:0,pricing_provenance_source:varchar:1,image_cost_micros_base:int8:0,image_cost_micros_hd:int8:0,audio_stt_cost_micros_per_second:int8:0,audio_tts_cost_micros_per_1k_chars:int8:0"},
	"org_provider_subscriptions":    {pk: "org_id,provider", cols: "org_id:varchar:0,provider:varchar:0,is_enabled:bool:0,auto_enable_new:bool:0,subscribed_at:timestamptz:0"},
	"org_model_policies":            {pk: "org_id,global_model_id", cols: "org_id:varchar:0,global_model_id:varchar:0,is_enabled:bool:0,approved_by:varchar:0,approved_at:timestamptz:0"},
	"provider_credentials":          {pk: "id", cols: "id:varchar:0,org_id:varchar:0,provider:varchar:0,name:varchar:0,base_url:varchar:0,encrypted_api_key:bytea:1,data_nonce:bytea:1,encrypted_dek:bytea:1,dek_nonce:bytea:1,headers:jsonb:0,is_active:bool:0,created_at:timestamptz:0,updated_at:timestamptz:0,key_version:int4:0,expires_at:timestamptz:1,last_rotated_at:timestamptz:1,last_validated_at:timestamptz:1"},
	"model_groups":                  {pk: "id", cols: "id:varchar:0,org_id:varchar:0,alias:varchar:0,description:text:0,routing_strategy:varchar:0,fallback_group_ids:_text:0,max_retries:int4:0,cooldown_seconds:int4:0,failure_threshold:int4:0,is_active:bool:0,created_at:timestamptz:0,updated_at:timestamptz:0,context_window_fallbacks:jsonb:0,content_policy_fallbacks:jsonb:0,fallback_targets:jsonb:0,retry_policy:jsonb:0,cooldown_policy:jsonb:0,drop_unsupported_params:bool:0,disable_cooldowns:bool:0,saturation_fallbacks:jsonb:0"},
	"model_deployments":             {pk: "id", cols: "id:varchar:0,model_group_id:varchar:0,global_model_id:varchar:0,credential_id:varchar:0,deployment_name:varchar:0,region:varchar:0,weight:int4:0,rpm_capacity:int4:0,tpm_capacity:int4:0,timeout_ms:int4:0,priority:int4:0,status:varchar:0,created_at:timestamptz:0,updated_at:timestamptz:0,tags:_text:0,max_budget_micros:int8:0,budget_reset_period:text:0,max_parallel_requests:int4:0,itpm_capacity:int4:0,otpm_capacity:int4:0"},
	"model_access_groups":           {pk: "id", cols: "id:varchar:0,org_id:varchar:0,name:varchar:0,description:text:0,max_budget_micros:int8:0,spent_micros:int8:0,budget_reset_period:varchar:0,budget_reset_at:timestamptz:1,rpm_limit:int4:0,tpm_limit:int4:0,itpm_limit:int4:0,otpm_limit:int4:0,tpd_limit:int8:0,max_concurrent:int4:0,is_active:bool:0,metadata:jsonb:0,created_at:timestamptz:0,updated_at:timestamptz:0,allowed_mcp_servers:_text:0,allowed_mcp_tools:_text:0,allowed_a2a_agents:_text:0"},
	"model_access_group_members":    {pk: "id", cols: "id:varchar:0,org_id:varchar:0,group_id:varchar:0,member_type:varchar:0,member_id:varchar:0,created_at:timestamptz:0"},
	"deployment_ptu_shares":         {pk: "id", cols: "id:varchar:0,org_id:varchar:0,deployment_id:varchar:0,team_id:varchar:0,reserved_rpm:int4:0,reserved_tpm:int4:0,created_at:timestamptz:0,updated_at:timestamptz:0"},
	"priority_classes":              {pk: "id", cols: "id:varchar:0,org_id:varchar:0,name:varchar:0,weight:float8:0,priority_rank:int4:0,max_borrow_multiple:float8:0,created_at:timestamptz:0"},
	"quota_policies":                {pk: "id", cols: "id:varchar:0,org_id:varchar:0,scope_type:varchar:0,scope_id:varchar:0,model_pattern:varchar:0,rpm_limit:int4:0,tpm_limit:int4:0,itpm_limit:int4:0,otpm_limit:int4:0,tpd_limit:int8:0,max_concurrent:int4:0,max_budget_micros:int8:0,spent_micros:int8:0,budget_reset_period:varchar:0,budget_reset_at:timestamptz:1,max_iterations:int4:0,window_ttl_sec:int4:0,is_active:bool:0,created_at:timestamptz:0,updated_at:timestamptz:0,rpd_limit:int8:0"},
	"budget_window_limits":          {pk: "id", cols: "id:varchar:0,org_id:varchar:0,scope_type:varchar:0,scope_id:varchar:0,window_type:varchar:0,max_budget_micros:int8:0,spent_micros:int8:0,window_reset_at:timestamptz:0,created_at:timestamptz:0,updated_at:timestamptz:0,rolling_hold_micros:int8:0,rolling_hold_expires_at:timestamptz:1"},
	"spend_logs":                    {pk: "id", cols: "id:text:0,request_id:text:0,org_id:varchar:0,team_id:varchar:1,user_id:varchar:1,virtual_key_id:varchar:1,endpoint:varchar:0,requested_model:varchar:0,resolved_model:varchar:0,provider:varchar:0,deployment_id:varchar:1,prompt_tokens:int4:0,completion_tokens:int4:0,cached_tokens:int4:0,reasoning_tokens:int4:0,total_tokens:int4:0,cost_micros:int8:0,latency_ms:int8:0,ttft_ms:int8:0,status_code:int4:0,is_stream:bool:0,cache_hit:bool:0,fallback_attempted:bool:0,retry_count:int4:0,error_message:text:1,created_at:timestamptz:0,pricing_version:int4:0,trace_id:varchar:1,protocol:varchar:0,protocol_target:varchar:1,pricing_status:varchar:0,pricing_provenance_source:varchar:1,modality:varchar:0,modality_units:jsonb:1,end_user_id:varchar:1,tags:_text:0,session_id:varchar:1,project_id:varchar:1,model_access_group_ids:_text:0,matched_quota_policy_ids:_text:0"},
	"stream_accounting_sessions":    {pk: "request_id", cols: "request_id:text:0,org_id:text:0,team_id:text:0,user_id:text:0,virtual_key_id:text:0,endpoint:text:0,requested_model:text:0,winning_deployment_id:text:0,provider:text:0,candidate_deployment_ids:jsonb:0,status:text:0,reservation_tokens:int8:0,usage:jsonb:0,cost_micros:int8:0,status_code:int4:0,error_code:text:0,created_at:timestamptz:0,updated_at:timestamptz:0,settled_at:timestamptz:1,settlement_id:text:0,recovered_estimated_micros:int8:0"},
	"quota_recovery_operations":     {pk: "operation_id", cols: "operation_id:text:0,request_id:text:0,org_id:text:0,status:text:0,compensations:jsonb:0,lease_until:timestamptz:0,last_error:text:0,created_at:timestamptz:0,updated_at:timestamptz:0"},
	"budget_reset_outbox":           {pk: "id", cols: "id:uuid:0,scope:text:0,entity_id:text:0,org_id:text:0,reset_at:timestamptz:0,created_at:timestamptz:0,delivered_at:timestamptz:1"},
	"guardrail_policies":            {pk: "org_id", cols: "org_id:varchar:0,enable_prompt_injection:bool:0,prompt_injection_action:varchar:0,enable_pii_detection:bool:0,pii_action:varchar:0,enable_secret_detection:bool:0,secret_action:varchar:0,blocked_keywords:_text:0,redact_output_pii:bool:0,updated_at:timestamptz:0,mode:varchar:0,scan_all_roles:bool:0,enable_toxicity_filter:bool:0,toxicity_action:varchar:0,toxicity_threshold:varchar:0,enabled_content_categories:_text:0,content_exceptions:_text:0,blocked_patterns:_text:0"},
	"guardrail_definitions":         {pk: "id", cols: "id:varchar:0,org_id:varchar:0,name:varchar:0,provider:varchar:0,hooks:jsonb:0,timeout_ms:int4:0,fail_open:bool:0,precedence:int4:0,config:jsonb:0,encrypted_secrets:text:0,encrypted_dek:text:0,created_at:timestamptz:0,updated_at:timestamptz:0,enabled:bool:0"},
	"mcp_runtime_settings":          {pk: "id", cols: "id:varchar:0,active_protocol_version:varchar:0,strict_schema_validation:bool:0,updated_by:varchar:0,updated_at:timestamptz:0"},
	"mcp_servers":                   {pk: "id", cols: "id:varchar:0,org_id:varchar:0,name:varchar:0,slug:varchar:0,protocol_version:varchar:0,transport_type:varchar:0,endpoint_url:text:0,config_version:int8:0,auth_type:varchar:0,encrypted_auth_secret:text:1,encrypted_auth_dek:text:1,static_headers:jsonb:1,oauth2_endpoint:text:1,oauth2_client_id:varchar:1,oauth2_scopes:_text:1,pinned_tool_hash:varchar:1,is_active:bool:0,created_at:timestamptz:0,updated_at:timestamptz:0,rpm_limit:int4:0,allowed_client_headers:_text:0"},
	"mcp_tools":                     {pk: "id", cols: "id:varchar:0,server_id:varchar:0,org_id:varchar:0,name:varchar:0,description:text:1,input_schema:jsonb:1,tool_def_hash:varchar:0,cost_per_call_micros:int8:0,is_active:bool:0,created_at:timestamptz:0,updated_at:timestamptz:0"},
	"mcp_toolsets":                  {pk: "id", cols: "id:varchar:0,org_id:varchar:0,name:varchar:0,slug:varchar:0,tool_ids:_text:0,is_active:bool:0,created_at:timestamptz:0,updated_at:timestamptz:0"},
	"mcp_user_credentials":          {pk: "id", cols: "id:varchar:0,server_id:varchar:0,user_id:varchar:0,org_id:varchar:0,encrypted_token:text:0,encrypted_dek:text:0,created_at:timestamptz:0,updated_at:timestamptz:0"},
	"a2a_agents":                    {pk: "id", cols: "id:varchar:0,org_id:varchar:0,name:varchar:0,slug:varchar:0,endpoint_url:text:0,agent_card_url:text:1,agent_card_json:text:1,task_visibility_mode:varchar:0,auth_type:varchar:0,encrypted_auth_secret:text:1,encrypted_auth_dek:text:1,max_task_iterations:int4:0,max_task_budget_micros:int8:0,is_active:bool:0,is_killed:bool:0,created_at:timestamptz:0,updated_at:timestamptz:0,is_public:bool:0"},
	"a2a_tasks":                     {pk: "id", cols: "id:varchar:0,agent_id:varchar:0,org_id:varchar:0,team_id:varchar:1,virtual_key_id:varchar:0,user_id:varchar:1,client_task_id:varchar:1,state:varchar:0,last_event_seq:int8:0,input_message_json:text:1,output_message_json:text:1,total_cost_micros:int8:0,created_at:timestamptz:0,updated_at:timestamptz:0,completed_at:timestamptz:1"},
	"a2a_task_events":               {pk: "id", cols: "id:varchar:0,task_id:varchar:0,event_seq:int8:0,event_type:varchar:0,payload_json:text:0,created_at:timestamptz:0"},
	"a2a_push_notification_configs": {pk: "id", cols: "id:varchar:0,task_id:varchar:0,target_url:text:0,auth_token:text:1,created_at:timestamptz:0"},
	"a2a_outbox_events":             {pk: "id", cols: "id:varchar:0,task_id:varchar:0,event_type:varchar:0,target_url:text:0,payload_json:text:0,status:varchar:0,attempt_count:int4:0,next_attempt_at:timestamptz:0,created_at:timestamptz:0"},
	"a2a_stream_publications":       {pk: "id", cols: "id:varchar:0,task_id:varchar:0,event_seq:int8:0,payload_json:text:0,published:bool:0,attempt_count:int4:0,next_attempt_at:timestamptz:0,created_at:timestamptz:0"},
	"files":                         {pk: "id", cols: "id:varchar:0,org_id:varchar:0,team_id:varchar:1,user_id:varchar:1,bytes:int8:0,created_at:timestamptz:0,filename:varchar:0,purpose:varchar:0,status:varchar:0,content_sha256:varchar:0,storage_path:text:0,upstream_provider:varchar:1,upstream_id:varchar:1,expires_at:timestamptz:1"},
	"batches":                       {pk: "id", cols: "id:varchar:0,org_id:varchar:0,team_id:varchar:1,input_file_id:varchar:0,output_file_id:varchar:1,error_file_id:varchar:1,endpoint:varchar:0,status:varchar:0,completion_window:varchar:0,created_at:timestamptz:0,completed_at:timestamptz:1,metadata:jsonb:1,request_counts:jsonb:1,upstream_provider:varchar:1,upstream_id:varchar:1,estimated_tokens:int8:0,reserved_cost_micros:int8:0,lease_owner:varchar:1,lease_until:timestamptz:1,attempt_count:int4:0,checkpoint_line:int8:0,last_error:text:0,virtual_key_id:text:0,user_id:text:0"},
	"outbox_capacity_gauges":        {pk: "outbox_name,shard_id", cols: "outbox_name:varchar:0,pending_count:int8:0,updated_at:timestamptz:0,shard_id:int2:0"},
	"spend_event_outbox":            {pk: "id", cols: "id:text:0,payload_json:jsonb:0,status:varchar:0,attempt_count:int4:0,next_attempt_at:timestamptz:0,locked_at:timestamptz:1,last_error:text:1,created_at:timestamptz:0,updated_at:timestamptz:0,gauge_shard:int2:0"},
	"audit_siem_outbox":             {pk: "id", cols: "id:varchar:0,audit_log_id:varchar:1,idempotency_key:varchar:0,payload_json:jsonb:0,status:varchar:0,lease_owner:varchar:1,lease_until:timestamptz:1,attempt_count:int4:0,next_attempt_at:timestamptz:0,last_error:text:0,delivered_at:timestamptz:1,created_at:timestamptz:0,updated_at:timestamptz:0,gauge_shard:int2:0"},
}

func buildStaticBaselineSnapshot() *baselineSchemaSnapshot {
	snap := &baselineSchemaSnapshot{
		tables:      make(map[string]struct{}, len(baselineStaticManifest)),
		columns:     make(map[string]map[string]baselineColumnSpec, len(baselineStaticManifest)),
		primaryKeys: make(map[string][]string, len(baselineStaticManifest)),
		indexes:     make(map[string]struct{}, len(requiredBaselineIndexes)),
		constraints: make(map[string]map[string]struct{}, len(requiredBaselineConstraints)),
	}
	for table, spec := range baselineStaticManifest {
		snap.tables[table] = struct{}{}
		snap.primaryKeys[table] = strings.Split(spec.pk, ",")
		colMap := make(map[string]baselineColumnSpec)
		for entry := range strings.SplitSeq(spec.cols, ",") {
			parts := strings.Split(entry, ":")
			if len(parts) != 3 {
				continue
			}
			colMap[parts[0]] = baselineColumnSpec{
				udtName:    parts[1],
				isNullable: parts[2] == "1",
			}
		}
		snap.columns[table] = colMap
	}
	for _, idx := range requiredBaselineIndexes {
		snap.indexes[idx] = struct{}{}
	}
	for _, rc := range requiredBaselineConstraints {
		if snap.constraints[rc.table] == nil {
			snap.constraints[rc.table] = make(map[string]struct{})
		}
		snap.constraints[rc.table][rc.constraint] = struct{}{}
	}
	return snap
}
