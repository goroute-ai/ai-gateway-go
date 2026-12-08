package storage

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/security/network"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// PostgresPoolOptions configures pgxpool sizing and lifetimes.
// Zero values preserve DSN parameters (e.g. pool_max_conns, pool_min_conns)
// or fall back to production defaults when unset in the DSN.
type PostgresPoolOptions struct {
	MaxConns        int32
	MinConns        int32
	MaxConnLifetime time.Duration
	MaxConnIdleTime time.Duration
	RDSIAM          *RDSIAMConfig
}

// PostgresPoolConfigInput captures resolved pool sizing and optional AWS RDS IAM
// authentication parameters without coupling internal/storage to internal/config.
type PostgresPoolConfigInput struct {
	MaxConns             int32
	MinConns             int32
	MaxConnLifetime      time.Duration
	MaxConnIdleTime      time.Duration
	RDSIAMEnabled        bool
	AllowAmbientCloudIAM bool
	RDSIAMRegion         string
	RDSIAMAccessKeyID    string
	RDSIAMSecretKey      string
	RDSIAMSessionToken   string
	RDSIAMRoleARN        string
	RDSIAMWebIdentity    string
	NetPolicy            *network.Policy
}

// BuildPostgresPoolOptions builds PostgresPoolOptions from resolved configuration
// parameters. When RDSIAMEnabled is true, a non-nil outbound NetPolicy is required.
func BuildPostgresPoolOptions(in PostgresPoolConfigInput) (PostgresPoolOptions, error) {
	opts := PostgresPoolOptions{
		MaxConns:        in.MaxConns,
		MinConns:        in.MinConns,
		MaxConnLifetime: in.MaxConnLifetime,
		MaxConnIdleTime: in.MaxConnIdleTime,
	}
	if !in.RDSIAMEnabled {
		return opts, nil
	}
	if in.NetPolicy == nil {
		return PostgresPoolOptions{}, errors.New("rds_iam: outbound network policy is required")
	}
	opts.RDSIAM = &RDSIAMConfig{
		Enabled:              true,
		AllowAmbientCloudIAM: in.AllowAmbientCloudIAM,
		Region:               in.RDSIAMRegion,
		AccessKeyID:          in.RDSIAMAccessKeyID,
		SecretAccessKey:      in.RDSIAMSecretKey,
		SessionToken:         in.RDSIAMSessionToken,
		RoleARN:              in.RDSIAMRoleARN,
		WebIdentityTokenFile: in.RDSIAMWebIdentity,
		NetPolicy:            in.NetPolicy,
	}
	return opts, nil
}

func dsnHasPoolParam(dsn, param string) bool {
	return strings.Contains(strings.ToLower(dsn), strings.ToLower(param)+"=")
}

func configurePostgresPool(dsn string, opts PostgresPoolOptions) (*pgxpool.Config, error) {
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, fmt.Errorf("parse postgres dsn: %w", err)
	}
	if opts.MaxConns > 0 {
		cfg.MaxConns = opts.MaxConns
	} else if !dsnHasPoolParam(dsn, "pool_max_conns") {
		cfg.MaxConns = 32
	}
	if opts.MinConns > 0 {
		cfg.MinConns = opts.MinConns
	} else if !dsnHasPoolParam(dsn, "pool_min_conns") {
		cfg.MinConns = 4
	}
	if opts.MaxConnLifetime > 0 {
		cfg.MaxConnLifetime = opts.MaxConnLifetime
	} else if !dsnHasPoolParam(dsn, "pool_max_conn_lifetime") {
		cfg.MaxConnLifetime = 30 * time.Minute
	}
	if opts.MaxConnIdleTime > 0 {
		cfg.MaxConnIdleTime = opts.MaxConnIdleTime
	} else if !dsnHasPoolParam(dsn, "pool_max_conn_idle_time") {
		cfg.MaxConnIdleTime = 5 * time.Minute
	}
	if opts.RDSIAM != nil && opts.RDSIAM.Enabled {
		if !postgresTLSVerifiesCertificate(cfg.ConnConfig.TLSConfig) {
			return nil, errRDSIAMVerifiedTLS
		}
		for _, fallback := range cfg.ConnConfig.Fallbacks {
			if !postgresTLSVerifiesCertificate(fallback.TLSConfig) {
				return nil, errRDSIAMVerifiedTLS
			}
		}
		iamCfg := *opts.RDSIAM
		if iamCfg.Host == "" {
			iamCfg.Host = cfg.ConnConfig.Host
		}
		if iamCfg.Port == 0 {
			iamCfg.Port = cfg.ConnConfig.Port
		}
		if iamCfg.DBUser == "" {
			iamCfg.DBUser = cfg.ConnConfig.User
		}
		provider, err := NewRDSIAMTokenProvider(iamCfg)
		if err != nil {
			return nil, fmt.Errorf("configure rds iam token provider: %w", err)
		}
		cfg.BeforeConnect = provider.BeforeConnect
	}
	return cfg, nil
}

var errRDSIAMVerifiedTLS = errors.New("rds_iam: PostgreSQL requires certificate-verified TLS for every connection (use sslmode=verify-full or verify-ca)")

// NewPostgresPool creates a configured pgxpool.Pool for PostgreSQL 16+ persistence.
func NewPostgresPool(ctx context.Context, dsn string) (*pgxpool.Pool, error) {
	return NewPostgresPoolWithOptions(ctx, dsn, PostgresPoolOptions{})
}

// NewPostgresPoolWithOptions creates a pgxpool.Pool respecting explicit options and DSN pool parameters.
func NewPostgresPoolWithOptions(ctx context.Context, dsn string, opts PostgresPoolOptions) (*pgxpool.Pool, error) {
	cfg, err := configurePostgresPool(dsn, opts)
	if err != nil {
		return nil, err
	}

	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("create postgres pool: %w", err)
	}
	pingCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := pool.Ping(pingCtx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("ping postgres: %w", err)
	}
	return pool, nil
}

const (
	schemaMigrationsAdvisoryLockID int64 = 0x676f726f75746501
	consolidatedBaselineMigration        = "0001_initial_schema.up.sql"
)

// ErrLegacyPreConsolidationSchema is returned when schema_migrations contains
// legacy pre-consolidation migration entries while the consolidated baseline
// migration (0001_initial_schema.up.sql) has not been recorded.
var ErrLegacyPreConsolidationSchema = errors.New("legacy pre-consolidation schema migrations detected")

// MigrationOptions controls schema migration execution.
type MigrationOptions struct {
	// DryRun verifies applied migration checksums and identifies pending
	// migrations without applying any migration SQL.
	DryRun bool
}

type migrationTableState struct {
	exists      bool
	hasChecksum bool
}

func withMigrationAdvisoryLock(ctx context.Context, pool *pgxpool.Pool, fn func(conn *pgxpool.Conn) error) error {
	if pool == nil {
		return errors.New("postgres pool is nil")
	}
	conn, err := pool.Acquire(ctx)
	if err != nil {
		return fmt.Errorf("acquire migration connection: %w", err)
	}
	defer conn.Release()

	if _, err := conn.Exec(ctx, `SELECT pg_advisory_lock($1)`, schemaMigrationsAdvisoryLockID); err != nil {
		return fmt.Errorf("acquire migration advisory lock: %w", err)
	}
	defer func() {
		unlockCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, _ = conn.Exec(unlockCtx, `SELECT pg_advisory_unlock($1)`, schemaMigrationsAdvisoryLockID)
	}()

	return fn(conn)
}

func inspectSchemaMigrationsTable(ctx context.Context, q interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}) (migrationTableState, error) {
	var exists bool
	if err := q.QueryRow(ctx, `SELECT to_regclass('schema_migrations') IS NOT NULL`).Scan(&exists); err != nil {
		return migrationTableState{}, fmt.Errorf("check schema_migrations table existence: %w", err)
	}
	if !exists {
		return migrationTableState{}, nil
	}
	var hasChecksum bool
	if err := q.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1
			FROM pg_attribute
			WHERE attrelid = to_regclass('schema_migrations')
			  AND attname = 'checksum'
			  AND NOT attisdropped
		)
	`).Scan(&hasChecksum); err != nil {
		return migrationTableState{}, fmt.Errorf("check schema_migrations checksum column: %w", err)
	}
	return migrationTableState{exists: true, hasChecksum: hasChecksum}, nil
}

func withMigrationLock(ctx context.Context, pool *pgxpool.Pool, dryRun bool, fn func(conn *pgxpool.Conn, state migrationTableState) error) error {
	return withMigrationAdvisoryLock(ctx, pool, func(conn *pgxpool.Conn) error {
		if dryRun {
			state, err := inspectSchemaMigrationsTable(ctx, conn)
			if err != nil {
				return err
			}
			return fn(conn, state)
		}

		if _, err := conn.Exec(ctx, `
			CREATE TABLE IF NOT EXISTS schema_migrations (
				filename TEXT PRIMARY KEY,
				applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
			)
		`); err != nil {
			return fmt.Errorf("ensure schema_migrations table: %w", err)
		}
		if _, err := conn.Exec(ctx, `
			ALTER TABLE schema_migrations ADD COLUMN IF NOT EXISTS checksum TEXT NOT NULL DEFAULT ''
		`); err != nil {
			return fmt.Errorf("ensure schema_migrations checksum column: %w", err)
		}

		return fn(conn, migrationTableState{exists: true, hasChecksum: true})
	})
}

func migrationChecksum(sqlBytes []byte) string {
	sum := sha256.Sum256(sqlBytes)
	return hex.EncodeToString(sum[:])
}

func applyMigrationSQL(ctx context.Context, conn *pgxpool.Conn, state migrationTableState, filename string, sqlBytes []byte, options MigrationOptions) error {
	if options.DryRun && !state.exists {
		return nil
	}
	if options.DryRun && !state.hasChecksum {
		var exists int
		err := conn.QueryRow(ctx, `SELECT 1 FROM schema_migrations WHERE filename = $1`, filename).Scan(&exists)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("check migration %s: %w", filename, err)
		}
		return nil
	}

	checksum := migrationChecksum(sqlBytes)
	var appliedChecksum string
	err := conn.QueryRow(ctx, `SELECT checksum FROM schema_migrations WHERE filename = $1`, filename).Scan(&appliedChecksum)
	switch {
	case err == nil:
		if strings.TrimSpace(appliedChecksum) == "" {
			// One-time backfill for rows recorded before checksum tracking existed.
			if options.DryRun {
				return nil
			}
			if _, updateErr := conn.Exec(ctx, `UPDATE schema_migrations SET checksum = $1 WHERE filename = $2 AND checksum = ''`, checksum, filename); updateErr != nil {
				return fmt.Errorf("backfill checksum for migration %s: %w", filename, updateErr)
			}
			return nil
		}
		if appliedChecksum != checksum {
			return fmt.Errorf("migration drift detected for %s: stored checksum %s does not match embedded checksum %s", filename, appliedChecksum, checksum)
		}
		return nil
	case !errors.Is(err, pgx.ErrNoRows):
		return fmt.Errorf("check migration %s: %w", filename, err)
	}
	if options.DryRun {
		return nil
	}

	tx, err := conn.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin migration tx %s: %w", filename, err)
	}
	if _, err := tx.Exec(ctx, string(sqlBytes)); err != nil {
		_ = tx.Rollback(ctx)
		return fmt.Errorf("execute migration %s: %w", filename, err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO schema_migrations (filename, checksum) VALUES ($1, $2)`, filename, checksum); err != nil {
		_ = tx.Rollback(ctx)
		return fmt.Errorf("record migration %s: %w", filename, err)
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit migration %s: %w", filename, err)
	}
	return nil
}

func applyMigrationFile(ctx context.Context, conn *pgxpool.Conn, state migrationTableState, migrationFilePath string, options MigrationOptions) error {
	cleanPath := filepath.Clean(migrationFilePath)
	filename := filepath.Base(cleanPath)
	sqlBytes, err := fs.ReadFile(os.DirFS(filepath.Dir(cleanPath)), filename)
	if err != nil {
		return fmt.Errorf("read migration file %s: %w", migrationFilePath, err)
	}
	return applyMigrationSQL(ctx, conn, state, filename, sqlBytes, options)
}

func checkLegacyPreConsolidationSchema(ctx context.Context, conn *pgxpool.Conn, state migrationTableState, targetUpFilenames []string) error {
	if !state.exists {
		return nil
	}
	targetSet := make(map[string]struct{}, len(targetUpFilenames))
	hasBaseline := false
	for _, name := range targetUpFilenames {
		targetSet[name] = struct{}{}
		if name == consolidatedBaselineMigration {
			hasBaseline = true
		}
	}
	if !hasBaseline {
		return nil
	}

	rows, err := conn.Query(ctx, `SELECT filename FROM schema_migrations ORDER BY filename ASC`)
	if err != nil {
		return fmt.Errorf("list applied schema migrations: %w", err)
	}
	defer rows.Close()

	var legacy []string
	baselineApplied := false
	for rows.Next() {
		var filename string
		if scanErr := rows.Scan(&filename); scanErr != nil {
			return fmt.Errorf("scan applied schema migration: %w", scanErr)
		}
		if filename == consolidatedBaselineMigration {
			baselineApplied = true
			continue
		}
		if _, known := targetSet[filename]; !known {
			legacy = append(legacy, filename)
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("iterate applied schema migrations: %w", err)
	}
	if baselineApplied || len(legacy) == 0 {
		return nil
	}
	return fmt.Errorf(
		"%w: found %d unrecognized pre-consolidation row(s) in schema_migrations (first: %s) without %s; run `gateway migrate --adopt-baseline` or see docs/nodes/operations/upgrading.md for baseline cutover instructions",
		ErrLegacyPreConsolidationSchema,
		len(legacy),
		legacy[0],
		consolidatedBaselineMigration,
	)
}

// RunMigrations executes a single SQL schema migration file on the PostgreSQL pool
// under a PostgreSQL advisory lock, skipping it if already recorded in schema_migrations.
func RunMigrations(ctx context.Context, pool *pgxpool.Pool, migrationFilePath string) error {
	cleanPath := filepath.Clean(migrationFilePath)
	filename := filepath.Base(cleanPath)
	return withMigrationLock(ctx, pool, false, func(conn *pgxpool.Conn, state migrationTableState) error {
		if err := checkLegacyPreConsolidationSchema(ctx, conn, state, []string{filename}); err != nil {
			return err
		}
		return applyMigrationFile(ctx, conn, state, migrationFilePath, MigrationOptions{})
	})
}

// RunMigrationsDir executes all unapplied *.up.sql migration files in dir in alphabetical order
// under a PostgreSQL advisory lock, recording each applied file in schema_migrations.
func RunMigrationsDir(ctx context.Context, pool *pgxpool.Pool, dir string) error {
	return RunMigrationsDirWithOptions(ctx, pool, dir, MigrationOptions{})
}

// RunMigrationsDirWithOptions is RunMigrationsDir with explicit MigrationOptions.
func RunMigrationsDirWithOptions(ctx context.Context, pool *pgxpool.Pool, dir string, options MigrationOptions) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("read migrations dir %s: %w", dir, err)
	}
	var upFiles []string
	var upNames []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".up.sql") {
			upFiles = append(upFiles, filepath.Join(dir, e.Name()))
			upNames = append(upNames, e.Name())
		}
	}
	sort.Strings(upFiles)
	sort.Strings(upNames)

	return withMigrationLock(ctx, pool, options.DryRun, func(conn *pgxpool.Conn, state migrationTableState) error {
		if err := checkLegacyPreConsolidationSchema(ctx, conn, state, upNames); err != nil {
			return err
		}
		for _, file := range upFiles {
			if err := applyMigrationFile(ctx, conn, state, file, options); err != nil {
				return err
			}
		}
		return nil
	})
}

// RunMigrationsFS executes all unapplied *.up.sql migration files from fsys in alphabetical order
// under a PostgreSQL advisory lock, recording each applied file in schema_migrations.
func RunMigrationsFS(ctx context.Context, pool *pgxpool.Pool, fsys fs.FS) error {
	return RunMigrationsFSWithOptions(ctx, pool, fsys, MigrationOptions{})
}

// RunMigrationsFSWithOptions is RunMigrationsFS with explicit MigrationOptions.
func RunMigrationsFSWithOptions(ctx context.Context, pool *pgxpool.Pool, fsys fs.FS, options MigrationOptions) error {
	if fsys == nil {
		return errors.New("migrations filesystem is nil")
	}
	entries, err := fs.ReadDir(fsys, ".")
	if err != nil {
		return fmt.Errorf("read embedded migrations fs: %w", err)
	}
	var upFiles []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".up.sql") {
			upFiles = append(upFiles, e.Name())
		}
	}
	sort.Strings(upFiles)

	return withMigrationLock(ctx, pool, options.DryRun, func(conn *pgxpool.Conn, state migrationTableState) error {
		if err := checkLegacyPreConsolidationSchema(ctx, conn, state, upFiles); err != nil {
			return err
		}
		for _, name := range upFiles {
			sqlBytes, readErr := fs.ReadFile(fsys, name)
			if readErr != nil {
				return fmt.Errorf("read embedded migration %s: %w", name, readErr)
			}
			if err := applyMigrationSQL(ctx, conn, state, name, sqlBytes, options); err != nil {
				return err
			}
		}
		return nil
	})
}

// RunMigrationsDirOrFS applies migrations from on-disk dir when present, falling back to
// embedded fallback when dir does not exist on disk. All other errors fail closed.
func RunMigrationsDirOrFS(ctx context.Context, pool *pgxpool.Pool, dir string, fallback fs.FS) error {
	return RunMigrationsDirOrFSWithOptions(ctx, pool, dir, fallback, MigrationOptions{})
}

// RunMigrationsDirOrFSWithOptions is RunMigrationsDirOrFS with explicit MigrationOptions.
func RunMigrationsDirOrFSWithOptions(ctx context.Context, pool *pgxpool.Pool, dir string, fallback fs.FS, options MigrationOptions) error {
	if strings.TrimSpace(dir) != "" {
		info, err := os.Stat(dir)
		if err == nil && info.IsDir() {
			return RunMigrationsDirWithOptions(ctx, pool, dir, options)
		}
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("stat migrations dir %s: %w", dir, err)
		}
	}
	if fallback == nil {
		return fmt.Errorf("migrations dir %s not found: %w", dir, os.ErrNotExist)
	}
	return RunMigrationsFSWithOptions(ctx, pool, fallback, options)
}

// PostgresRepository implements Repository backed directly by PostgreSQL 16+.
type PostgresRepository struct {
	pool                     *pgxpool.Pool
	auditObserverMu          sync.RWMutex
	auditObserver            func(*domain.AuditLog) error
	auditSIEMConfigureMu     sync.RWMutex
	auditSIEMOutboxEnabled   bool
	auditSIEMOutboxLimit     int
	poisonObserverMu         sync.RWMutex
	poisonObserver           func()
	lookupMu                 sync.Mutex
	lookupCalls              map[string]*postgresLookupCall
	pricingSummaryMu         sync.Mutex
	pricingSummaryCache      GlobalModelPricingSummary
	pricingSummaryAt         time.Time
	pricingSummaryRebuilds   atomic.Uint64
	subscriptionQueries      atomic.Uint64
	emptySubscriptionQueries atomic.Uint64
	guardrailQueries         atomic.Uint64
	missingGuardrailQueries  atomic.Uint64
}

const postgresPricingSummaryTTL = 2 * time.Second

func (p *PostgresRepository) invalidatePricingSummaryCache() {
	p.pricingSummaryMu.Lock()
	p.pricingSummaryAt = time.Time{}
	p.pricingSummaryMu.Unlock()
}

// HasPostgresPool reports whether the repository is backed by a live PostgreSQL connection pool.
func (p *PostgresRepository) HasPostgresPool() bool {
	return p != nil && p.pool != nil
}

type postgresLookupCall struct {
	done    chan struct{}
	value   any
	err     error
	cancel  context.CancelFunc
	waiters int
}

// coalesceLookup shares only concurrent reads; missing rows are not retained,
// so policy changes on another replica become visible on the next lookup.
//
// Each in-flight lookup tracks its callers. When the last waiter cancels, the
// derived work context is canceled immediately so the underlying PostgreSQL
// query stops and releases its pooled connection instead of pinning it for the
// full lease timeout.
func (p *PostgresRepository) coalesceLookup(ctx context.Context, key string, fn func(context.Context) (any, error)) (any, error) {
	p.lookupMu.Lock()
	if p.lookupCalls == nil {
		p.lookupCalls = make(map[string]*postgresLookupCall)
	}
	if call := p.lookupCalls[key]; call != nil {
		call.waiters++
		p.lookupMu.Unlock()
		return p.awaitLookupCall(ctx, key, call)
	}
	workCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	call := &postgresLookupCall{
		done:    make(chan struct{}),
		cancel:  cancel,
		waiters: 1,
	}
	p.lookupCalls[key] = call
	p.lookupMu.Unlock()

	go func() {
		value, err := fn(workCtx)
		p.lookupMu.Lock()
		call.value = value
		call.err = err
		if p.lookupCalls[key] == call {
			delete(p.lookupCalls, key)
		}
		close(call.done)
		p.lookupMu.Unlock()
		cancel()
	}()

	return p.awaitLookupCall(ctx, key, call)
}

func (p *PostgresRepository) awaitLookupCall(ctx context.Context, key string, call *postgresLookupCall) (any, error) {
	select {
	case <-call.done:
		return call.value, call.err
	case <-ctx.Done():
		p.lookupMu.Lock()
		call.waiters--
		if call.waiters <= 0 {
			if p.lookupCalls[key] == call {
				delete(p.lookupCalls, key)
			}
			call.cancel()
		}
		p.lookupMu.Unlock()
		return nil, ctx.Err()
	}
}

func (p *PostgresRepository) LookupQueryStats() (uint64, uint64, uint64, uint64) {
	return p.subscriptionQueries.Load(), p.emptySubscriptionQueries.Load(), p.guardrailQueries.Load(), p.missingGuardrailQueries.Load()
}

// NewPostgresRepository wraps a live pgxpool.Pool with Repository persistence.
// Callers that want the default global model catalogue seeded in PostgreSQL
// should invoke SeedGlobalCatalogue explicitly (for example during Bootstrap).
func NewPostgresRepository(_ context.Context, pool *pgxpool.Pool) (*PostgresRepository, error) {
	if pool == nil {
		return nil, errPostgresPoolUninitialized
	}
	return &PostgresRepository{
		pool:        pool,
		lookupCalls: make(map[string]*postgresLookupCall),
	}, nil
}

// errPostgresPoolUninitialized is returned when a PostgresRepository method is
// invoked without an initialized database connection pool.
var errPostgresPoolUninitialized = errors.New("storage: postgres pool is uninitialized")

// Ping verifies PostgreSQL database pool connectivity.
func (p *PostgresRepository) Ping(ctx context.Context) error {
	if p.pool == nil {
		return errPostgresPoolUninitialized
	}
	return p.pool.Ping(ctx)
}

type globalModelQueryRower interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

const upsertGlobalModelSQL = `
		INSERT INTO global_models (
			id, provider, model_name, display_name, max_input_tokens, max_output_tokens,
			supports_streaming, supports_tools, supports_vision, supports_reasoning, supports_embeddings,
			input_cost_micros_per_1m, output_cost_micros_per_1m, cached_input_cost_micros_per_1m,
			cache_write_cost_micros_per_1m, reasoning_cost_micros_per_1m,
			image_cost_micros_base, image_cost_micros_hd,
			audio_stt_cost_micros_per_second, audio_tts_cost_micros_per_1k_chars, modality_pricing_json,
			pricing_version, pricing_status, pricing_provenance_source,
			pricing_effective_date, quality_tier, lifecycle_status, deprecation_date, capabilities, supported_operations,
			supports_inference, discovered_at, updated_at
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,$25,$26,$27,$28,$29,$30,$31,NOW(),NOW())
		ON CONFLICT (id) DO UPDATE SET
			display_name = EXCLUDED.display_name,
			max_input_tokens = EXCLUDED.max_input_tokens,
			max_output_tokens = EXCLUDED.max_output_tokens,
			supports_streaming = EXCLUDED.supports_streaming,
			supports_tools = EXCLUDED.supports_tools,
			supports_vision = EXCLUDED.supports_vision,
			supports_reasoning = EXCLUDED.supports_reasoning,
			supports_embeddings = EXCLUDED.supports_embeddings,
			input_cost_micros_per_1m = CASE
				WHEN global_models.pricing_status IN ('verified','custom') AND EXCLUDED.pricing_status NOT IN ('verified','custom')
				THEN global_models.input_cost_micros_per_1m ELSE EXCLUDED.input_cost_micros_per_1m END,
			output_cost_micros_per_1m = CASE
				WHEN global_models.pricing_status IN ('verified','custom') AND EXCLUDED.pricing_status NOT IN ('verified','custom')
				THEN global_models.output_cost_micros_per_1m ELSE EXCLUDED.output_cost_micros_per_1m END,
			cached_input_cost_micros_per_1m = CASE
				WHEN global_models.pricing_status IN ('verified','custom') AND EXCLUDED.pricing_status NOT IN ('verified','custom')
				THEN global_models.cached_input_cost_micros_per_1m ELSE EXCLUDED.cached_input_cost_micros_per_1m END,
			cache_write_cost_micros_per_1m = CASE
				WHEN global_models.pricing_status IN ('verified','custom') AND EXCLUDED.pricing_status NOT IN ('verified','custom')
				THEN global_models.cache_write_cost_micros_per_1m ELSE EXCLUDED.cache_write_cost_micros_per_1m END,
			reasoning_cost_micros_per_1m = CASE
				WHEN global_models.pricing_status IN ('verified','custom') AND EXCLUDED.pricing_status NOT IN ('verified','custom')
				THEN global_models.reasoning_cost_micros_per_1m ELSE EXCLUDED.reasoning_cost_micros_per_1m END,
			image_cost_micros_base = CASE
				WHEN global_models.pricing_status IN ('verified','custom') AND EXCLUDED.pricing_status NOT IN ('verified','custom')
				THEN global_models.image_cost_micros_base ELSE EXCLUDED.image_cost_micros_base END,
			image_cost_micros_hd = CASE
				WHEN global_models.pricing_status IN ('verified','custom') AND EXCLUDED.pricing_status NOT IN ('verified','custom')
				THEN global_models.image_cost_micros_hd ELSE EXCLUDED.image_cost_micros_hd END,
			audio_stt_cost_micros_per_second = CASE
				WHEN global_models.pricing_status IN ('verified','custom') AND EXCLUDED.pricing_status NOT IN ('verified','custom')
				THEN global_models.audio_stt_cost_micros_per_second ELSE EXCLUDED.audio_stt_cost_micros_per_second END,
			audio_tts_cost_micros_per_1k_chars = CASE
				WHEN global_models.pricing_status IN ('verified','custom') AND EXCLUDED.pricing_status NOT IN ('verified','custom')
				THEN global_models.audio_tts_cost_micros_per_1k_chars ELSE EXCLUDED.audio_tts_cost_micros_per_1k_chars END,
			modality_pricing_json = CASE
				WHEN global_models.pricing_status IN ('verified','custom') AND EXCLUDED.pricing_status NOT IN ('verified','custom')
				THEN global_models.modality_pricing_json ELSE EXCLUDED.modality_pricing_json END,
			pricing_version = CASE
				WHEN global_models.pricing_status IN ('verified','custom') AND EXCLUDED.pricing_status NOT IN ('verified','custom')
				THEN global_models.pricing_version
				WHEN $32 THEN global_models.pricing_version ELSE EXCLUDED.pricing_version END,
			pricing_status = CASE
				WHEN global_models.pricing_status IN ('verified','custom') AND EXCLUDED.pricing_status NOT IN ('verified','custom')
				THEN global_models.pricing_status ELSE EXCLUDED.pricing_status END,
			pricing_provenance_source = CASE
				WHEN global_models.pricing_status IN ('verified','custom') AND EXCLUDED.pricing_status NOT IN ('verified','custom')
				THEN global_models.pricing_provenance_source ELSE EXCLUDED.pricing_provenance_source END,
			pricing_effective_date = CASE
				WHEN global_models.pricing_status IN ('verified','custom') AND EXCLUDED.pricing_status NOT IN ('verified','custom')
				THEN global_models.pricing_effective_date ELSE EXCLUDED.pricing_effective_date END,
			quality_tier = EXCLUDED.quality_tier,
			lifecycle_status = EXCLUDED.lifecycle_status,
			deprecation_date = EXCLUDED.deprecation_date,
			capabilities = EXCLUDED.capabilities,
			supported_operations = CASE
				WHEN global_models.pricing_status IN ('verified','custom') AND EXCLUDED.pricing_status NOT IN ('verified','custom')
					AND jsonb_array_length(COALESCE(global_models.supported_operations, '[]'::jsonb)) > 0
				THEN global_models.supported_operations ELSE EXCLUDED.supported_operations END,
			supports_inference = EXCLUDED.supports_inference,
			updated_at = NOW()
		RETURNING pricing_version, discovered_at, updated_at`

func upsertGlobalModelArgs(m *domain.GlobalModel) []any {
	if m.ID == "" {
		m.ID = fmt.Sprintf("%s/%s", m.Provider, m.ModelName)
	}
	capsJSON, _ := json.Marshal(m.ResolveCapabilities())
	if len(capsJSON) == 0 {
		capsJSON = []byte("{}")
	}
	opsJSON, _ := json.Marshal(m.SupportedOperations)
	if len(opsJSON) == 0 || string(opsJSON) == "null" {
		opsJSON = []byte("[]")
	}
	modPricingJSON, _ := json.Marshal(m.ModalityPricingJSON)
	if len(modPricingJSON) == 0 || string(modPricingJSON) == "null" {
		modPricingJSON = []byte("{}")
	}
	pv := m.PricingVersion
	if pv <= 0 {
		pv = 1
	}
	pricingStatus := string(domain.ResolvePricingStatus(m))
	return []any{
		m.ID, string(m.Provider), m.ModelName, m.DisplayName, m.MaxInputTokens, m.MaxOutputTokens,
		m.SupportsStreaming, m.SupportsTools, m.SupportsVision, m.SupportsReasoning, m.SupportsEmbeddings,
		m.InputCostMicrosPer1M, m.OutputCostMicrosPer1M, m.CachedInputCostMicrosPer1M,
		m.CacheWriteCostMicrosPer1M, m.ReasoningCostMicrosPer1M,
		m.ImageCostMicrosBase, m.ImageCostMicrosHD,
		m.AudioSTTCostMicrosPerSecond, m.AudioTTSCostMicrosPer1KChars, modPricingJSON,
		pv, pricingStatus, m.PricingProvenanceSource,
		m.PricingEffectiveDate, m.QualityTier, string(m.LifecycleStatus), m.DeprecationDate, capsJSON, opsJSON,
		m.SupportsInference, m.PricingVersion <= 0,
	}
}

// upsertGlobalModelWith performs the shared global-model upsert against either a
// pool or a transaction so dynamic provisioning can keep catalogue, group, and
// deployment writes atomic.
func upsertGlobalModelWith(ctx context.Context, q globalModelQueryRower, m *domain.GlobalModel) error {
	err := q.QueryRow(ctx, upsertGlobalModelSQL, upsertGlobalModelArgs(m)...).Scan(&m.PricingVersion, &m.DiscoveredAt, &m.UpdatedAt)
	if err != nil {
		return mapUniqueViolation(err, fmt.Sprintf("global model (%s, %s)", m.Provider, m.ModelName))
	}
	return nil
}

// SeedGlobalCatalogue upserts the provided GlobalModel entries in a single
// transactional pgx.Batch so startup seeding avoids N sequential round-trips
// and propagates any persistence failure explicitly.
func (p *PostgresRepository) SeedGlobalCatalogue(ctx context.Context, models []*domain.GlobalModel) error {
	if p == nil || p.pool == nil {
		return errPostgresPoolUninitialized
	}
	queued := make([]*domain.GlobalModel, 0, len(models))
	batch := &pgx.Batch{}
	for _, m := range models {
		if m == nil {
			continue
		}
		batch.Queue(upsertGlobalModelSQL, upsertGlobalModelArgs(m)...)
		queued = append(queued, m)
	}
	if len(queued) == 0 {
		return nil
	}

	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin seed global catalogue tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	br := tx.SendBatch(ctx, batch)
	for _, m := range queued {
		if err := br.QueryRow().Scan(&m.PricingVersion, &m.DiscoveredAt, &m.UpdatedAt); err != nil {
			_ = br.Close()
			return mapUniqueViolation(err, fmt.Sprintf("global model (%s, %s)", m.Provider, m.ModelName))
		}
	}
	if err := br.Close(); err != nil {
		return fmt.Errorf("close seed global catalogue batch: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit seed global catalogue tx: %w", err)
	}
	p.invalidatePricingSummaryCache()
	return nil
}

func (p *PostgresRepository) UpsertGlobalModel(ctx context.Context, m *domain.GlobalModel) error {
	if p.pool == nil {
		return errPostgresPoolUninitialized
	}
	if err := upsertGlobalModelWith(ctx, p.pool, m); err != nil {
		return err
	}
	p.invalidatePricingSummaryCache()
	return nil
}

// CatalogueModelRepository provides atomic catalogue model creation and update
// operations that persist versioned model_pricing_history rows alongside global_models.
type CatalogueModelRepository interface {
	CreateCatalogueModel(ctx context.Context, gm *domain.GlobalModel, changedBy string) (*domain.GlobalModel, error)
	UpdateCatalogueModel(ctx context.Context, gm *domain.GlobalModel, changedBy string) (*domain.GlobalModel, error)
}

func insertPricingHistoryTx(ctx context.Context, tx pgx.Tx, gm *domain.GlobalModel, changedBy string) error {
	if changedBy == "" {
		changedBy = "admin"
	}
	_, err := tx.Exec(ctx, `
		INSERT INTO model_pricing_history (
			id, global_model_id, pricing_version,
			input_cost_micros_per_1m, output_cost_micros_per_1m,
			cached_input_cost_micros_per_1m, reasoning_cost_micros_per_1m,
			image_cost_micros_base, image_cost_micros_hd,
			audio_stt_cost_micros_per_second, audio_tts_cost_micros_per_1k_chars,
			pricing_status, pricing_provenance_source, changed_by, effective_from
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,NOW())`,
		uuid.NewString(), gm.ID, gm.PricingVersion,
		gm.InputCostMicrosPer1M, gm.OutputCostMicrosPer1M,
		gm.CachedInputCostMicrosPer1M, gm.ReasoningCostMicrosPer1M,
		gm.ImageCostMicrosBase, gm.ImageCostMicrosHD,
		gm.AudioSTTCostMicrosPerSecond, gm.AudioTTSCostMicrosPer1KChars,
		string(gm.PricingStatus), gm.PricingProvenanceSource, changedBy,
	)
	return err
}

// CreateCatalogueModel atomically inserts a new GlobalModel and, for attested
// verified/custom pricing, records version 1 in model_pricing_history.
func (p *PostgresRepository) CreateCatalogueModel(ctx context.Context, m *domain.GlobalModel, changedBy string) (*domain.GlobalModel, error) {
	if p.pool == nil {
		return nil, errPostgresPoolUninitialized
	}
	if m == nil {
		return nil, errors.New("global model is required")
	}
	cp := *m
	if cp.ID == "" {
		cp.ID = fmt.Sprintf("%s/%s", cp.Provider, cp.ModelName)
	}
	if cp.PricingVersion <= 0 {
		cp.PricingVersion = 1
	}
	cp.PricingStatus = domain.ResolvePricingStatus(&cp)
	capsJSON, _ := json.Marshal(cp.Capabilities)
	if len(capsJSON) == 0 || string(capsJSON) == "null" {
		capsJSON = []byte("{}")
	}
	opsJSON, _ := json.Marshal(cp.SupportedOperations)
	if len(opsJSON) == 0 || string(opsJSON) == "null" {
		opsJSON = []byte("[]")
	}
	modPricingJSON, _ := json.Marshal(cp.ModalityPricingJSON)
	if len(modPricingJSON) == 0 || string(modPricingJSON) == "null" {
		modPricingJSON = []byte("{}")
	}

	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("begin create catalogue model tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	const q = `
		INSERT INTO global_models (
			id, provider, model_name, display_name, max_input_tokens, max_output_tokens,
			supports_streaming, supports_tools, supports_vision, supports_reasoning, supports_embeddings,
			input_cost_micros_per_1m, output_cost_micros_per_1m, cached_input_cost_micros_per_1m,
			cache_write_cost_micros_per_1m, reasoning_cost_micros_per_1m,
			image_cost_micros_base, image_cost_micros_hd,
			audio_stt_cost_micros_per_second, audio_tts_cost_micros_per_1k_chars, modality_pricing_json,
			pricing_version, pricing_status, pricing_provenance_source,
			pricing_effective_date, quality_tier, lifecycle_status, deprecation_date, capabilities, supported_operations,
			supports_inference, discovered_at, updated_at
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,$25,$26,$27,$28,$29,$30,$31,NOW(),NOW())
		RETURNING discovered_at, updated_at`
	if err := tx.QueryRow(ctx, q,
		cp.ID, string(cp.Provider), cp.ModelName, cp.DisplayName, cp.MaxInputTokens, cp.MaxOutputTokens,
		cp.SupportsStreaming, cp.SupportsTools, cp.SupportsVision, cp.SupportsReasoning, cp.SupportsEmbeddings,
		cp.InputCostMicrosPer1M, cp.OutputCostMicrosPer1M, cp.CachedInputCostMicrosPer1M,
		cp.CacheWriteCostMicrosPer1M, cp.ReasoningCostMicrosPer1M,
		cp.ImageCostMicrosBase, cp.ImageCostMicrosHD,
		cp.AudioSTTCostMicrosPerSecond, cp.AudioTTSCostMicrosPer1KChars, modPricingJSON,
		cp.PricingVersion, string(cp.PricingStatus), cp.PricingProvenanceSource,
		cp.PricingEffectiveDate, cp.QualityTier, string(cp.LifecycleStatus), cp.DeprecationDate, capsJSON, opsJSON,
		cp.SupportsInference,
	).Scan(&cp.DiscoveredAt, &cp.UpdatedAt); err != nil {
		return nil, mapUniqueViolation(err, fmt.Sprintf("global model (%s, %s)", cp.Provider, cp.ModelName))
	}

	if cp.PricingStatus == domain.PricingStatusVerified || cp.PricingStatus == domain.PricingStatusCustom {
		if err := insertPricingHistoryTx(ctx, tx, &cp, changedBy); err != nil {
			return nil, fmt.Errorf("insert model_pricing_history v1 %s: %w", cp.ID, err)
		}
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("commit create catalogue model tx %s: %w", cp.ID, err)
	}
	p.invalidatePricingSummaryCache()
	return &cp, nil
}

// UpdateCatalogueModel atomically updates an existing GlobalModel, increments
// PricingVersion and writes a model_pricing_history row whenever any priced field,
// status, or provenance changed, and maps unique constraint violations to ErrConflict.
func (p *PostgresRepository) UpdateCatalogueModel(ctx context.Context, m *domain.GlobalModel, changedBy string) (*domain.GlobalModel, error) {
	if p.pool == nil {
		return nil, errPostgresPoolUninitialized
	}
	if m == nil || strings.TrimSpace(m.ID) == "" {
		return nil, errors.New("global model id is required")
	}

	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("begin update catalogue model tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// Serialize concurrent catalogue/pricing writers on the model row so the
	// pricing version read below cannot be lost between transactions.
	before, err := lockGlobalModelTx(ctx, tx, m.ID)
	if err != nil {
		return nil, err
	}
	next := *m
	next.PricingStatus = domain.ResolvePricingStatus(&next)
	pricingChanged := domain.PricingChanged(before, &next)
	next.PricingVersion = before.PricingVersion
	if next.PricingVersion <= 0 {
		next.PricingVersion = 1
	}
	if pricingChanged {
		next.PricingVersion = before.PricingVersion + 1
		if next.PricingVersion <= 0 {
			next.PricingVersion = 1
		}
	}

	capsJSON, _ := json.Marshal(next.Capabilities)
	if len(capsJSON) == 0 || string(capsJSON) == "null" {
		capsJSON = []byte("{}")
	}
	opsJSON, _ := json.Marshal(next.SupportedOperations)
	if len(opsJSON) == 0 || string(opsJSON) == "null" {
		opsJSON = []byte("[]")
	}
	modPricingJSON, _ := json.Marshal(next.ModalityPricingJSON)
	if len(modPricingJSON) == 0 || string(modPricingJSON) == "null" {
		modPricingJSON = []byte("{}")
	}

	const q = `
		UPDATE global_models SET
			provider = $2,
			model_name = $3,
			display_name = $4,
			max_input_tokens = $5,
			max_output_tokens = $6,
			supports_streaming = $7,
			supports_tools = $8,
			supports_vision = $9,
			supports_reasoning = $10,
			supports_embeddings = $11,
			input_cost_micros_per_1m = $12,
			output_cost_micros_per_1m = $13,
			cached_input_cost_micros_per_1m = $14,
			cache_write_cost_micros_per_1m = $15,
			reasoning_cost_micros_per_1m = $16,
			image_cost_micros_base = $17,
			image_cost_micros_hd = $18,
			audio_stt_cost_micros_per_second = $19,
			audio_tts_cost_micros_per_1k_chars = $20,
			modality_pricing_json = $21,
			pricing_version = $22,
			pricing_status = $23,
			pricing_provenance_source = $24,
			pricing_effective_date = $25,
			quality_tier = $26,
			lifecycle_status = $27,
			deprecation_date = $28,
			capabilities = $29,
			supported_operations = $30,
			supports_inference = $31,
			updated_at = NOW()
		WHERE id = $1
		RETURNING discovered_at, updated_at`
	if err := tx.QueryRow(ctx, q,
		next.ID, string(next.Provider), next.ModelName, next.DisplayName, next.MaxInputTokens, next.MaxOutputTokens,
		next.SupportsStreaming, next.SupportsTools, next.SupportsVision, next.SupportsReasoning, next.SupportsEmbeddings,
		next.InputCostMicrosPer1M, next.OutputCostMicrosPer1M, next.CachedInputCostMicrosPer1M,
		next.CacheWriteCostMicrosPer1M, next.ReasoningCostMicrosPer1M,
		next.ImageCostMicrosBase, next.ImageCostMicrosHD,
		next.AudioSTTCostMicrosPerSecond, next.AudioTTSCostMicrosPer1KChars, modPricingJSON,
		next.PricingVersion, string(next.PricingStatus), next.PricingProvenanceSource,
		next.PricingEffectiveDate, next.QualityTier, string(next.LifecycleStatus), next.DeprecationDate, capsJSON, opsJSON,
		next.SupportsInference,
	).Scan(&next.DiscoveredAt, &next.UpdatedAt); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, mapUniqueViolation(err, fmt.Sprintf("global model (%s, %s)", next.Provider, next.ModelName))
	}
	if pricingChanged {
		if err := insertPricingHistoryTx(ctx, tx, &next, changedBy); err != nil {
			return nil, fmt.Errorf("insert model_pricing_history %s: %w", next.ID, err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("commit update catalogue model tx %s: %w", next.ID, err)
	}
	p.invalidatePricingSummaryCache()
	return &next, nil
}

const globalModelSelectCols = `id, provider, model_name, display_name, max_input_tokens, max_output_tokens, supports_streaming, supports_tools, supports_vision, supports_reasoning, supports_embeddings, input_cost_micros_per_1m, output_cost_micros_per_1m, cached_input_cost_micros_per_1m, cache_write_cost_micros_per_1m, reasoning_cost_micros_per_1m, image_cost_micros_base, image_cost_micros_hd, audio_stt_cost_micros_per_second, audio_tts_cost_micros_per_1k_chars, COALESCE(modality_pricing_json, '{}'::jsonb), pricing_version, COALESCE(pricing_status, 'unknown'), COALESCE(pricing_provenance_source, ''), COALESCE(pricing_effective_date, ''), COALESCE(quality_tier, 0), lifecycle_status, deprecation_date, COALESCE(capabilities, '{}'::jsonb), COALESCE(supported_operations, '[]'::jsonb), supports_inference, discovered_at, updated_at`

func scanGlobalModel(row rowScanner) (*domain.GlobalModel, error) {
	var m domain.GlobalModel
	var prov, status, pricingStatus string
	var rawCaps, rawOps, rawModPricing []byte
	if err := row.Scan(
		&m.ID, &prov, &m.ModelName, &m.DisplayName, &m.MaxInputTokens, &m.MaxOutputTokens,
		&m.SupportsStreaming, &m.SupportsTools, &m.SupportsVision, &m.SupportsReasoning, &m.SupportsEmbeddings,
		&m.InputCostMicrosPer1M, &m.OutputCostMicrosPer1M, &m.CachedInputCostMicrosPer1M,
		&m.CacheWriteCostMicrosPer1M, &m.ReasoningCostMicrosPer1M,
		&m.ImageCostMicrosBase, &m.ImageCostMicrosHD,
		&m.AudioSTTCostMicrosPerSecond, &m.AudioTTSCostMicrosPer1KChars, &rawModPricing,
		&m.PricingVersion, &pricingStatus, &m.PricingProvenanceSource,
		&m.PricingEffectiveDate, &m.QualityTier, &status, &m.DeprecationDate, &rawCaps, &rawOps, &m.SupportsInference,
		&m.DiscoveredAt, &m.UpdatedAt,
	); err != nil {
		return nil, err
	}
	m.Provider = domain.ProviderType(prov)
	m.PricingStatus = domain.PricingStatus(pricingStatus)
	m.LifecycleStatus = domain.ModelLifecycleStatus(status)
	if len(rawCaps) > 0 {
		_ = json.Unmarshal(rawCaps, &m.Capabilities)
	}
	if len(rawOps) > 0 {
		_ = json.Unmarshal(rawOps, &m.SupportedOperations)
	}
	if len(rawModPricing) > 0 {
		_ = json.Unmarshal(rawModPricing, &m.ModalityPricingJSON)
	}
	return &m, nil
}

// lockGlobalModelTx selects a global model row FOR UPDATE so concurrent
// catalogue and pricing writers serialize their pricing_version increments.
func lockGlobalModelTx(ctx context.Context, tx pgx.Tx, id string) (*domain.GlobalModel, error) {
	m, err := scanGlobalModel(tx.QueryRow(ctx, `SELECT `+globalModelSelectCols+` FROM global_models WHERE id = $1 FOR UPDATE`, id))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("lock global model %q: %w", id, err)
	}
	return m, nil
}

func (p *PostgresRepository) GetGlobalModel(ctx context.Context, id string) (*domain.GlobalModel, error) {
	if p.pool == nil {
		return nil, errPostgresPoolUninitialized
	}
	const q = `SELECT ` + globalModelSelectCols + ` FROM global_models WHERE id = $1`
	m, err := scanGlobalModel(p.pool.QueryRow(ctx, q, id))
	if err != nil {
		return nil, mapRoutingLookupError(err, fmt.Sprintf("global model %q", id))
	}
	return m, nil
}

func hydrateByIDs[T any](
	ctx context.Context,
	pool *pgxpool.Pool,
	query string,
	ids []string,
	scan func(rowScanner) (T, error),
	key func(T) string,
) (map[string]T, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	if pool == nil {
		return nil, errPostgresPoolUninitialized
	}
	rows, err := pool.Query(ctx, query, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[string]T, len(ids))
	for rows.Next() {
		item, err := scan(rows)
		if err != nil {
			return nil, err
		}
		out[key(item)] = item
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func (p *PostgresRepository) hydrateGlobalModels(ctx context.Context, ids []string) (map[string]*domain.GlobalModel, error) {
	const q = `SELECT ` + globalModelSelectCols + ` FROM global_models WHERE id = ANY($1)`
	return hydrateByIDs(ctx, p.pool, q, ids, scanGlobalModel, func(m *domain.GlobalModel) string { return m.ID })
}

func (p *PostgresRepository) ListGlobalModels(ctx context.Context) ([]*domain.GlobalModel, error) {
	if p.pool == nil {
		return nil, errPostgresPoolUninitialized
	}
	const q = `SELECT ` + globalModelSelectCols + ` FROM global_models ORDER BY id ASC LIMIT 1001`
	rows, err := p.pool.Query(ctx, q)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*domain.GlobalModel
	for rows.Next() {
		m, err := scanGlobalModel(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func (p *PostgresRepository) ListGlobalModelsByName(ctx context.Context, provider domain.ProviderType, modelName string) ([]*domain.GlobalModel, error) {
	if p.pool == nil {
		return nil, errPostgresPoolUninitialized
	}
	var (
		rows pgx.Rows
		err  error
	)
	if provider != "" {
		const q = `SELECT ` + globalModelSelectCols + ` FROM global_models WHERE provider = $1 AND model_name = $2`
		rows, err = p.pool.Query(ctx, q, string(provider), modelName)
	} else {
		const q = `SELECT ` + globalModelSelectCols + ` FROM global_models WHERE model_name = $1`
		rows, err = p.pool.Query(ctx, q, modelName)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*domain.GlobalModel
	for rows.Next() {
		m, err := scanGlobalModel(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func (p *PostgresRepository) GlobalModelCatalogSize() int {
	if p.pool == nil {
		return 0
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	var count int
	if err := p.pool.QueryRow(ctx, "SELECT COUNT(*) FROM global_models").Scan(&count); err != nil {
		return 0
	}
	return count
}

func (p *PostgresRepository) GetGlobalModelPricingSummary(ctx context.Context) (GlobalModelPricingSummary, error) {
	if p.pool == nil {
		return GlobalModelPricingSummary{}, errPostgresPoolUninitialized
	}
	p.pricingSummaryMu.Lock()
	if !p.pricingSummaryAt.IsZero() && time.Since(p.pricingSummaryAt) < postgresPricingSummaryTTL {
		cached := p.pricingSummaryCache
		cached.Rebuilt = false
		p.pricingSummaryMu.Unlock()
		return cached, nil
	}
	p.pricingSummaryMu.Unlock()

	const q = `
		SELECT
			COUNT(*)::int,
			COUNT(*) FILTER (WHERE pricing_status IN ('verified','custom'))::int,
			COALESCE(MAX(input_cost_micros_per_1m) FILTER (WHERE pricing_status IN ('verified','custom')), 0),
			COALESCE(MAX(cached_input_cost_micros_per_1m) FILTER (WHERE pricing_status IN ('verified','custom')), 0),
			COALESCE(MAX(cache_write_cost_micros_per_1m) FILTER (WHERE pricing_status IN ('verified','custom')), 0),
			COALESCE(MAX(output_cost_micros_per_1m) FILTER (WHERE pricing_status IN ('verified','custom')), 0),
			COALESCE(MAX(reasoning_cost_micros_per_1m) FILTER (WHERE pricing_status IN ('verified','custom')), 0),
			COALESCE(MAX(max_output_tokens) FILTER (WHERE pricing_status IN ('verified','custom')), 0)
		FROM global_models`

	var summary GlobalModelPricingSummary
	if err := p.pool.QueryRow(ctx, q).Scan(
		&summary.CatalogSize,
		&summary.PricedModelCount,
		&summary.InputCostMicrosPer1M,
		&summary.CachedInputCostMicrosPer1M,
		&summary.CacheWriteCostMicrosPer1M,
		&summary.OutputCostMicrosPer1M,
		&summary.ReasoningCostMicrosPer1M,
		&summary.MaxOutputTokens,
	); err != nil {
		return GlobalModelPricingSummary{}, fmt.Errorf("query global model pricing summary: %w", err)
	}
	summary.HasPricedModels = summary.PricedModelCount > 0
	summary.Rebuilt = true

	p.pricingSummaryMu.Lock()
	p.pricingSummaryCache = summary
	p.pricingSummaryAt = time.Now()
	p.pricingSummaryMu.Unlock()
	p.pricingSummaryRebuilds.Add(1)
	return summary, nil
}

func (p *PostgresRepository) PricingSummaryRebuilds() uint64 {
	return p.pricingSummaryRebuilds.Load()
}

func (p *PostgresRepository) UpdateModelPricing(ctx context.Context, modelID string, inputMicros, outputMicros, cachedMicros, reasoningMicros int64, status domain.PricingStatus, provenance, effectiveDate, changedBy string) (*domain.GlobalModel, error) {
	if p.pool == nil {
		return nil, errPostgresPoolUninitialized
	}
	var resolvedID string
	if existing, err := p.GetGlobalModel(ctx, modelID); err == nil && existing != nil {
		resolvedID = existing.ID
	} else {
		matches, listErr := p.ListGlobalModelsByName(ctx, "", modelID)
		if listErr != nil || len(matches) == 0 {
			return nil, ErrNotFound
		}
		resolvedID = matches[0].ID
	}

	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("begin pricing update tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// Lock the row before reading its version so concurrent writers cannot both
	// compute the same next version or lose one another's update.
	existing, err := lockGlobalModelTx(ctx, tx, resolvedID)
	if err != nil {
		return nil, err
	}

	next := *existing
	next.PricingVersion++
	if next.PricingVersion <= 0 {
		next.PricingVersion = 1
	}
	next.InputCostMicrosPer1M = inputMicros
	next.OutputCostMicrosPer1M = outputMicros
	if cachedMicros >= 0 {
		next.CachedInputCostMicrosPer1M = cachedMicros
	}
	if reasoningMicros >= 0 {
		next.ReasoningCostMicrosPer1M = reasoningMicros
	}
	if status != "" {
		next.PricingStatus = status
	} else {
		next.PricingStatus = domain.PricingStatusVerified
	}
	if provenance != "" {
		next.PricingProvenanceSource = provenance
	}
	if effectiveDate != "" {
		next.PricingEffectiveDate = effectiveDate
	}
	if changedBy == "" {
		changedBy = "admin"
	}

	if err := tx.QueryRow(ctx, `
		UPDATE global_models SET
			pricing_version = $2,
			input_cost_micros_per_1m = $3,
			output_cost_micros_per_1m = $4,
			cached_input_cost_micros_per_1m = $5,
			reasoning_cost_micros_per_1m = $6,
			pricing_status = $7,
			pricing_provenance_source = $8,
			pricing_effective_date = $9,
			updated_at = NOW()
		WHERE id = $1
		RETURNING updated_at`,
		next.ID, next.PricingVersion, next.InputCostMicrosPer1M, next.OutputCostMicrosPer1M, next.CachedInputCostMicrosPer1M, next.ReasoningCostMicrosPer1M,
		string(next.PricingStatus), next.PricingProvenanceSource, next.PricingEffectiveDate,
	).Scan(&next.UpdatedAt); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("update global_models pricing %s: %w", next.ID, err)
	}

	if err := insertPricingHistoryTx(ctx, tx, &next, changedBy); err != nil {
		return nil, fmt.Errorf("insert model_pricing_history %s: %w", next.ID, err)
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("commit pricing update tx %s: %w", next.ID, err)
	}

	p.invalidatePricingSummaryCache()
	return &next, nil
}

func (p *PostgresRepository) ListModelPricingHistory(ctx context.Context, modelID string) ([]*domain.ModelPricingHistory, error) {
	if p.pool == nil {
		return nil, errPostgresPoolUninitialized
	}
	const q = `
		SELECT h.id, h.global_model_id, h.pricing_version,
		       h.input_cost_micros_per_1m, h.output_cost_micros_per_1m,
		       h.cached_input_cost_micros_per_1m, h.reasoning_cost_micros_per_1m,
		       COALESCE(h.image_cost_micros_base, 0), COALESCE(h.image_cost_micros_hd, 0),
		       COALESCE(h.audio_stt_cost_micros_per_second, 0), COALESCE(h.audio_tts_cost_micros_per_1k_chars, 0),
		       COALESCE(h.pricing_status, 'unknown'), COALESCE(h.pricing_provenance_source, ''),
		       h.changed_by, h.effective_from
		FROM model_pricing_history h
		LEFT JOIN global_models gm ON gm.id = h.global_model_id
		WHERE h.global_model_id = $1 OR gm.model_name = $1
		ORDER BY h.pricing_version DESC, h.effective_from DESC
		LIMIT 1001`
	rows, err := p.pool.Query(ctx, q, modelID)
	if err != nil {
		return nil, fmt.Errorf("query model_pricing_history %s: %w", modelID, err)
	}
	defer rows.Close()
	out := make([]*domain.ModelPricingHistory, 0)
	for rows.Next() {
		var h domain.ModelPricingHistory
		var status string
		if err := rows.Scan(
			&h.ID, &h.GlobalModelID, &h.PricingVersion,
			&h.InputCostMicrosPer1M, &h.OutputCostMicrosPer1M,
			&h.CachedInputCostMicrosPer1M, &h.ReasoningCostMicrosPer1M,
			&h.ImageCostMicrosBase, &h.ImageCostMicrosHD,
			&h.AudioSTTCostMicrosPerSecond, &h.AudioTTSCostMicrosPer1KChars,
			&status, &h.PricingProvenanceSource,
			&h.ChangedBy, &h.EffectiveFrom,
		); err != nil {
			return nil, fmt.Errorf("scan model_pricing_history: %w", err)
		}
		h.PricingStatus = domain.PricingStatus(status)
		out = append(out, &h)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate model_pricing_history: %w", err)
	}
	return out, nil
}

// GetKEKState loads the authoritative active Vault KEK fingerprint from PostgreSQL.
func (p *PostgresRepository) GetKEKState(ctx context.Context) (*domain.KEKState, error) {
	if p.pool == nil {
		return nil, errPostgresPoolUninitialized
	}
	var st domain.KEKState
	err := p.pool.QueryRow(ctx, `
		SELECT active_fingerprint, version, rotated_at, rotated_by
		FROM kek_state
		WHERE id = 1`).Scan(&st.ActiveFingerprint, &st.Version, &st.RotatedAt, &st.RotatedBy)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("query kek_state: %w", err)
	}
	return &st, nil
}

// UpsertKEKState records the newly active Vault KEK fingerprint in PostgreSQL atomically.
func (p *PostgresRepository) UpsertKEKState(ctx context.Context, activeFingerprint, rotatedBy string) (*domain.KEKState, error) {
	if p.pool == nil {
		return nil, errPostgresPoolUninitialized
	}
	if rotatedBy == "" {
		rotatedBy = "system"
	}
	var st domain.KEKState
	err := p.pool.QueryRow(ctx, `
		INSERT INTO kek_state (id, active_fingerprint, version, rotated_at, rotated_by)
		VALUES (1, $1, 1, NOW(), $2)
		ON CONFLICT (id) DO UPDATE SET
			active_fingerprint = EXCLUDED.active_fingerprint,
			version = kek_state.version + 1,
			rotated_at = NOW(),
			rotated_by = EXCLUDED.rotated_by
		RETURNING active_fingerprint, version, rotated_at, rotated_by`,
		activeFingerprint, rotatedBy,
	).Scan(&st.ActiveFingerprint, &st.Version, &st.RotatedAt, &st.RotatedBy)
	if err != nil {
		return nil, fmt.Errorf("upsert kek_state: %w", err)
	}
	return &st, nil
}

func marshalBudgetFallbacks(fallbacks map[string][]string) []byte {
	if len(fallbacks) == 0 {
		return []byte("{}")
	}
	b, err := json.Marshal(fallbacks)
	if err != nil || len(b) == 0 || string(b) == "null" {
		return []byte("{}")
	}
	return b
}

func unmarshalBudgetFallbacks(raw []byte) map[string][]string {
	if len(raw) == 0 {
		return nil
	}
	var m map[string][]string
	if err := json.Unmarshal(raw, &m); err != nil || len(m) == 0 {
		return nil
	}
	return m
}

func intsToInt32(in []int) []int32 {
	if in == nil {
		return nil
	}
	out := make([]int32, len(in))
	for i, v := range in {
		out[i] = int32(v)
	}
	return out
}

func int32sToInts(in []int32) []int {
	if in == nil {
		return nil
	}
	out := make([]int, len(in))
	for i, v := range in {
		out[i] = int(v)
	}
	return out
}
