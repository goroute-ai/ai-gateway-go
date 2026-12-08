package storage

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/migrations"
	"github.com/jackc/pgx/v5/pgxpool"
)

func livePostgresDSN() string {
	if v := os.Getenv("GATEWAY_POSTGRES_DSN"); v != "" {
		return v
	}
	return "postgres://gateway:gateway@localhost:15432/aigateway_test?sslmode=disable"
}

func openLivePostgresPoolForMigrationTest(t *testing.T) *pgxpool.Pool {
	t.Helper()
	pool, err := NewPostgresPool(t.Context(), livePostgresDSN())
	if err != nil {
		if os.Getenv("GATEWAY_REQUIRE_LIVE_DEPS") == "1" {
			t.Fatalf("GATEWAY_REQUIRE_LIVE_DEPS=1 set, but PostgreSQL unreachable: %v", err)
		}
		t.Skipf("skipping live PostgreSQL migration test: %v", err)
	}
	t.Cleanup(pool.Close)
	return pool
}

func resetPublicSchema(t *testing.T, pool *pgxpool.Pool) {
	t.Helper()
	if _, err := pool.Exec(t.Context(), `DROP SCHEMA public CASCADE; CREATE SCHEMA public;`); err != nil {
		t.Fatalf("reset public schema: %v", err)
	}
}

func TestPostgres_ConsolidatedBaselineLifecycleAndRoundTrip(t *testing.T) {
	ctx := t.Context()
	pool := openLivePostgresPoolForMigrationTest(t)
	resetPublicSchema(t, pool)

	migrationsDir := filepath.Join("..", "..", "migrations")

	if err := RunMigrationsDir(ctx, pool, migrationsDir); err != nil {
		t.Fatalf("RunMigrationsDir initial baseline failed: %v", err)
	}
	if err := RunMigrationsDir(ctx, pool, migrationsDir); err != nil {
		t.Fatalf("RunMigrationsDir idempotent re-run failed: %v", err)
	}
	if err := RunMigrationsFS(ctx, pool, migrations.UpFS); err != nil {
		t.Fatalf("RunMigrationsFS idempotent re-run failed: %v", err)
	}

	var recordedFilename, recordedChecksum string
	var recordedCount int
	if err := pool.QueryRow(ctx, `SELECT COUNT(*) FROM schema_migrations`).Scan(&recordedCount); err != nil {
		t.Fatalf("count schema_migrations: %v", err)
	}
	if recordedCount != 1 {
		t.Fatalf("expected exactly 1 schema_migrations row, got %d", recordedCount)
	}
	if err := pool.QueryRow(ctx, `SELECT filename, checksum FROM schema_migrations`).Scan(&recordedFilename, &recordedChecksum); err != nil {
		t.Fatalf("query schema_migrations row: %v", err)
	}
	if recordedFilename != consolidatedBaselineMigration || strings.TrimSpace(recordedChecksum) == "" {
		t.Fatalf("unexpected schema_migrations entry: filename=%q checksum=%q", recordedFilename, recordedChecksum)
	}

	assertSchemaTablesExist(t, ctx, pool)
	assertSchemaTablesAbsent(t, ctx, pool)
	assertSchemaColumnsExist(t, ctx, pool)
	assertSchemaIndexesAndConstraintsExist(t, ctx, pool)
	assertBaselineSeedRows(t, ctx, pool)
	verifyBaselineRepositoryRoundTrips(t, ctx, pool)
}

func TestPostgres_ConsolidatedBaselineDownAndReUp(t *testing.T) {
	ctx := t.Context()
	pool := openLivePostgresPoolForMigrationTest(t)
	resetPublicSchema(t, pool)

	migrationsDir := filepath.Join("..", "..", "migrations")
	if err := RunMigrationsDir(ctx, pool, migrationsDir); err != nil {
		t.Fatalf("RunMigrationsDir up failed: %v", err)
	}

	downSQL, err := os.ReadFile(filepath.Join(migrationsDir, "0001_initial_schema.down.sql"))
	if err != nil {
		t.Fatalf("read 0001_initial_schema.down.sql: %v", err)
	}
	if _, err := pool.Exec(ctx, string(downSQL)); err != nil {
		t.Fatalf("exec 0001_initial_schema.down.sql: %v", err)
	}

	var remainingTables int
	if err := pool.QueryRow(ctx, `
		SELECT COUNT(*)
		FROM information_schema.tables
		WHERE table_schema = 'public' AND table_name <> 'schema_migrations'
	`).Scan(&remainingTables); err != nil {
		t.Fatalf("count remaining tables after down migration: %v", err)
	}
	if remainingTables != 0 {
		t.Fatalf("expected 0 GoRoute tables after down migration, got %d", remainingTables)
	}

	if _, err := pool.Exec(ctx, `DELETE FROM schema_migrations WHERE filename = $1`, consolidatedBaselineMigration); err != nil {
		t.Fatalf("clear baseline migration record: %v", err)
	}
	if err := RunMigrationsDir(ctx, pool, migrationsDir); err != nil {
		t.Fatalf("RunMigrationsDir re-up after down failed: %v", err)
	}
	if err := RunMigrationsDir(ctx, pool, migrationsDir); err != nil {
		t.Fatalf("RunMigrationsDir second idempotent re-up failed: %v", err)
	}

	assertSchemaTablesExist(t, ctx, pool)
	assertBaselineSeedRows(t, ctx, pool)
}

func TestPostgres_LegacyPreConsolidationGuard(t *testing.T) {
	ctx := t.Context()
	pool := openLivePostgresPoolForMigrationTest(t)
	resetPublicSchema(t, pool)
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `DROP SCHEMA public CASCADE; CREATE SCHEMA public;`)
	})

	if _, err := pool.Exec(ctx, `
		CREATE TABLE schema_migrations (
			filename TEXT PRIMARY KEY,
			applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			checksum TEXT NOT NULL DEFAULT ''
		);
		INSERT INTO schema_migrations (filename, checksum)
		VALUES ('0001_init_schema.up.sql', 'legacy-sha256-placeholder');
	`); err != nil {
		t.Fatalf("seed legacy schema_migrations row: %v", err)
	}

	migrationsDir := filepath.Join("..", "..", "migrations")

	for _, tc := range []struct {
		name string
		run  func() error
	}{
		{
			name: "RunMigrationsDir",
			run: func() error {
				return RunMigrationsDir(ctx, pool, migrationsDir)
			},
		},
		{
			name: "RunMigrationsFS",
			run: func() error {
				return RunMigrationsFS(ctx, pool, migrations.UpFS)
			},
		},
		{
			name: "RunMigrationsDirDryRun",
			run: func() error {
				return RunMigrationsDirWithOptions(ctx, pool, migrationsDir, MigrationOptions{DryRun: true})
			},
		},
		{
			name: "RunMigrationsSingleFile",
			run: func() error {
				return RunMigrations(ctx, pool, filepath.Join(migrationsDir, consolidatedBaselineMigration))
			},
		},
	} {
		err := tc.run()
		if !errors.Is(err, ErrLegacyPreConsolidationSchema) {
			t.Fatalf("%s: expected ErrLegacyPreConsolidationSchema, got %v", tc.name, err)
		}
		if !strings.Contains(err.Error(), "docs/nodes/operations/upgrading.md") {
			t.Fatalf("%s: expected docs/nodes/operations/upgrading.md pointer in error, got %v", tc.name, err)
		}
		if !strings.Contains(err.Error(), "gateway migrate --adopt-baseline") {
			t.Fatalf("%s: expected gateway migrate --adopt-baseline hint in error, got %v", tc.name, err)
		}
	}

	var appTables int
	if err := pool.QueryRow(ctx, `
		SELECT COUNT(*)
		FROM information_schema.tables
		WHERE table_schema = 'public' AND table_name <> 'schema_migrations'
	`).Scan(&appTables); err != nil {
		t.Fatalf("count application tables after aborted legacy migration: %v", err)
	}
	if appTables != 0 {
		t.Fatalf("expected 0 application tables created after legacy guard abort, got %d", appTables)
	}
}

func TestPostgres_DryRunOnEmptyAndPreChecksumSchemaMigrations(t *testing.T) {
	ctx := t.Context()
	pool := openLivePostgresPoolForMigrationTest(t)
	resetPublicSchema(t, pool)
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `DROP SCHEMA public CASCADE; CREATE SCHEMA public;`)
	})

	migrationsDir := filepath.Join("..", "..", "migrations")

	// Fresh empty database: dry-run must not create schema_migrations or any app tables.
	if err := RunMigrationsDirWithOptions(ctx, pool, migrationsDir, MigrationOptions{DryRun: true}); err != nil {
		t.Fatalf("dry-run on fresh empty database failed: %v", err)
	}
	var tableExists bool
	if err := pool.QueryRow(ctx, `SELECT to_regclass('schema_migrations') IS NOT NULL`).Scan(&tableExists); err != nil {
		t.Fatalf("check schema_migrations after dry-run: %v", err)
	}
	if tableExists {
		t.Fatal("expected dry-run on fresh empty database not to create schema_migrations")
	}

	// Pre-checksum schema_migrations table: dry-run must not run ALTER TABLE ADD COLUMN checksum.
	if _, err := pool.Exec(ctx, `
		CREATE TABLE schema_migrations (
			filename TEXT PRIMARY KEY,
			applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
		)
	`); err != nil {
		t.Fatalf("create pre-checksum schema_migrations table: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO schema_migrations (filename) VALUES ($1)`, consolidatedBaselineMigration); err != nil {
		t.Fatalf("seed pre-checksum schema_migrations row: %v", err)
	}
	if err := RunMigrationsDirWithOptions(ctx, pool, migrationsDir, MigrationOptions{DryRun: true}); err != nil {
		t.Fatalf("dry-run on pre-checksum schema_migrations failed: %v", err)
	}
	var hasChecksumCol bool
	if err := pool.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM information_schema.columns
			WHERE table_schema = 'public' AND table_name = 'schema_migrations' AND column_name = 'checksum'
		)
	`).Scan(&hasChecksumCol); err != nil {
		t.Fatalf("check checksum column after dry-run: %v", err)
	}
	if hasChecksumCol {
		t.Fatal("expected dry-run on pre-checksum schema_migrations not to alter schema_migrations")
	}
}

func assertSchemaTablesExist(t *testing.T, ctx context.Context, pool *pgxpool.Pool) {
	t.Helper()
	expectedTables := []string{
		"organizations",
		"teams",
		"users",
		"projects",
		"team_memberships",
		"virtual_keys",
		"virtual_key_deprecated_hashes",
		"jwt_key_mappings",
		"access_group_rules",
		"end_users",
		"tags",
		"operator_sessions",
		"auth_invalidation_events",
		"auth_invalidation_cursors",
		"kek_state",
		"audit_logs",
		"global_models",
		"model_pricing_history",
		"org_provider_subscriptions",
		"org_model_policies",
		"provider_credentials",
		"model_groups",
		"model_deployments",
		"model_access_groups",
		"model_access_group_members",
		"deployment_ptu_shares",
		"priority_classes",
		"quota_policies",
		"budget_window_limits",
		"spend_logs",
		"stream_accounting_sessions",
		"quota_recovery_operations",
		"budget_reset_outbox",
		"guardrail_policies",
		"guardrail_definitions",
		"mcp_runtime_settings",
		"mcp_servers",
		"mcp_tools",
		"mcp_toolsets",
		"mcp_user_credentials",
		"a2a_agents",
		"a2a_tasks",
		"a2a_task_events",
		"a2a_push_notification_configs",
		"a2a_outbox_events",
		"a2a_stream_publications",
		"files",
		"batches",
		"outbox_capacity_gauges",
		"spend_event_outbox",
		"audit_siem_outbox",
	}
	for _, tbl := range expectedTables {
		var exists bool
		if err := pool.QueryRow(ctx, `
			SELECT EXISTS (
				SELECT 1 FROM information_schema.tables
				WHERE table_schema = 'public' AND table_name = $1
			)`, tbl).Scan(&exists); err != nil || !exists {
			t.Fatalf("expected table %s after consolidated baseline (exists=%v, err=%v)", tbl, exists, err)
		}
	}
}

func assertSchemaTablesAbsent(t *testing.T, ctx context.Context, pool *pgxpool.Pool) {
	t.Helper()
	for _, removed := range []string{
		"user_credentials",
		"guardrail_bindings",
		"tool_policies",
		"daily_guardrail_metrics",
		"daily_guardrail_usage_units",
		"spend_log_guardrails",
	} {
		var exists bool
		if err := pool.QueryRow(ctx, `
			SELECT EXISTS (
				SELECT 1 FROM information_schema.tables
				WHERE table_schema = 'public' AND table_name = $1
			)`, removed).Scan(&exists); err != nil || exists {
			t.Fatalf("expected deprecated table %s to be absent (exists=%v, err=%v)", removed, exists, err)
		}
	}
}

func assertSchemaColumnsExist(t *testing.T, ctx context.Context, pool *pgxpool.Pool) {
	t.Helper()
	checks := []struct {
		table string
		cols  []string
	}{
		{"global_models", []string{
			"discovered_at", "supported_operations", "cache_write_cost_micros_per_1m",
			"image_cost_micros_base", "audio_tts_cost_micros_per_1k_chars",
			"pricing_status", "supports_inference", "quality_tier",
		}},
		{"model_pricing_history", []string{
			"image_cost_micros_base", "image_cost_micros_hd",
			"audio_stt_cost_micros_per_second", "audio_tts_cost_micros_per_1k_chars",
		}},
		{"guardrail_policies", []string{
			"enable_toxicity_filter", "toxicity_action", "toxicity_threshold",
			"enabled_content_categories", "content_exceptions", "blocked_patterns",
		}},
		{"guardrail_definitions", []string{"enabled"}},
		{"model_groups", []string{
			"context_window_fallbacks", "content_policy_fallbacks", "fallback_targets",
			"retry_policy", "cooldown_policy", "drop_unsupported_params",
			"disable_cooldowns", "saturation_fallbacks",
		}},
		{"model_deployments", []string{
			"tags", "max_budget_micros", "budget_reset_period",
			"max_parallel_requests", "itpm_capacity", "otpm_capacity",
		}},
		{"organizations", []string{
			"enforce_guaranteed_throughput", "developer_self_serve_keys",
			"key_expiry_alert_days", "lifecycle_webhook_url",
		}},
		{"teams", []string{
			"enforce_guaranteed_throughput", "default_member_max_budget_micros",
			"team_member_permissions", "min_priority_rank", "allowed_routing_tags",
		}},
		{"virtual_keys", []string{
			"last_rotated_at", "rotation_count", "revoked_at", "revoked_by",
			"expiry_alert_sent_days", "staged_key_hash", "min_priority_rank", "allowed_routing_tags",
		}},
		{"users", []string{"scim_external_id", "scim_active", "oidc_issuer"}},
		{"audit_logs", []string{"before_value", "after_value"}},
		{"mcp_runtime_settings", []string{"id", "active_protocol_version", "strict_schema_validation", "updated_by", "updated_at"}},
		{"mcp_servers", []string{"allowed_client_headers"}},
		{"a2a_agents", []string{"is_public"}},
		{"stream_accounting_sessions", []string{"settlement_id", "recovered_estimated_micros"}},
		{"outbox_capacity_gauges", []string{"shard_id"}},
		{"spend_event_outbox", []string{"gauge_shard"}},
		{"audit_siem_outbox", []string{"gauge_shard"}},
		{"batches", []string{"estimated_tokens", "reserved_cost_micros", "lease_owner", "checkpoint_line"}},
	}
	for _, tc := range checks {
		for _, col := range tc.cols {
			var exists bool
			if err := pool.QueryRow(ctx, `
				SELECT EXISTS (
					SELECT 1 FROM information_schema.columns
					WHERE table_schema = 'public' AND table_name = $1 AND column_name = $2
				)`, tc.table, col).Scan(&exists); err != nil || !exists {
				t.Fatalf("expected column %s.%s (exists=%v, err=%v)", tc.table, col, exists, err)
			}
		}
	}
}

func assertSchemaIndexesAndConstraintsExist(t *testing.T, ctx context.Context, pool *pgxpool.Pool) {
	t.Helper()
	for _, idx := range []string{
		"idx_users_org_lower_email",
		"idx_users_org_issuer_subject",
		"idx_users_org_scim_external_id",
		"idx_audit_logs_org_created_id",
		"idx_audit_logs_created_at_retention",
		"idx_spend_logs_created_at_retention",
		"idx_spend_logs_org_created_summary",
		"idx_batches_claimable",
	} {
		var exists bool
		if err := pool.QueryRow(ctx, `
			SELECT EXISTS (
				SELECT 1 FROM pg_indexes WHERE schemaname = 'public' AND indexname = $1
			)`, idx).Scan(&exists); err != nil || !exists {
			t.Fatalf("expected index %s (exists=%v, err=%v)", idx, exists, err)
		}
	}

	for _, tc := range []struct {
		table      string
		constraint string
	}{
		{"model_pricing_history", "uq_model_pricing_history_model_version"},
		{"jwt_key_mappings", "jwt_key_mappings_org_id_issuer_claim_name_claim_value_key"},
		{"outbox_capacity_gauges", "outbox_capacity_gauges_pkey"},
	} {
		var exists bool
		if err := pool.QueryRow(ctx, `
			SELECT EXISTS (
				SELECT 1 FROM pg_constraint
				WHERE connamespace = 'public'::regnamespace
				  AND conrelid = $1::regclass
				  AND conname = $2
			)`, "public."+tc.table, tc.constraint).Scan(&exists); err != nil || !exists {
			t.Fatalf("expected constraint %s on %s (exists=%v, err=%v)", tc.constraint, tc.table, exists, err)
		}
	}
}

func assertBaselineSeedRows(t *testing.T, ctx context.Context, pool *pgxpool.Pool) {
	t.Helper()
	for _, outbox := range []string{"spend", "audit_siem"} {
		var shardCount int
		if err := pool.QueryRow(ctx, `
			SELECT COUNT(*)
			FROM outbox_capacity_gauges
			WHERE outbox_name = $1 AND shard_id BETWEEN 0 AND 15
		`, outbox).Scan(&shardCount); err != nil || shardCount != 16 {
			t.Fatalf("expected 16 gauge shards for %s, got count=%d err=%v", outbox, shardCount, err)
		}
	}

	var modelSeedCount int
	if err := pool.QueryRow(ctx, `
		SELECT COUNT(*)
		FROM global_models
		WHERE id IN (
			'groq/llama-3.1-8b-instant',
			'openrouter/openai/gpt-4o-mini',
			'ollama/qwen2.5:0.5b',
			'ollama/all-minilm:latest',
			'gemini/gemini-2.5-flash',
			'gemini/gemini-2.5-pro',
			'gemini/gemini-2.5-flash-lite',
			'gemini/gemini-embedding-001',
			'openai/omni-moderation-latest',
			'openai/text-moderation-latest'
		) AND pricing_status = 'verified'
	`).Scan(&modelSeedCount); err != nil || modelSeedCount != 10 {
		t.Fatalf("expected 10 verified baseline global_models seeds, got count=%d err=%v", modelSeedCount, err)
	}

	var protocolVersion string
	var strictValidation bool
	if err := pool.QueryRow(ctx, `
		SELECT active_protocol_version, strict_schema_validation
		FROM mcp_runtime_settings
		WHERE id = 'default'
	`).Scan(&protocolVersion, &strictValidation); err != nil {
		t.Fatalf("query mcp_runtime_settings default row: %v", err)
	}
	if protocolVersion != string(domain.MCPProtocolVersion20260728) || strictValidation {
		t.Fatalf("unexpected default mcp_runtime_settings row: version=%q strict=%v", protocolVersion, strictValidation)
	}
}

func verifyBaselineRepositoryRoundTrips(t *testing.T, ctx context.Context, pool *pgxpool.Pool) {
	t.Helper()
	repo, err := NewPostgresRepository(ctx, pool)
	if err != nil {
		t.Fatalf("NewPostgresRepository: %v", err)
	}

	gm := &domain.GlobalModel{
		ID:                           "openai/live-pg-roundtrip",
		Provider:                     domain.ProviderOpenAI,
		ModelName:                    "live-pg-roundtrip",
		DisplayName:                  "Live PG Roundtrip",
		SupportsInference:            true,
		LifecycleStatus:              domain.ModelStatusActive,
		PricingStatus:                domain.PricingStatusVerified,
		InputCostMicrosPer1M:         2500000,
		OutputCostMicrosPer1M:        10000000,
		CachedInputCostMicrosPer1M:   1250000,
		CacheWriteCostMicrosPer1M:    3125000,
		ImageCostMicrosBase:          40000,
		AudioTTSCostMicrosPer1KChars: 15000,
		SupportedOperations:          []domain.OperationType{domain.OperationChat, domain.OperationResponses},
		Capabilities: domain.ModelCapabilities{
			Tools:  domain.CapabilitySupported,
			Vision: domain.CapabilitySupported,
		},
	}
	if err := repo.UpsertGlobalModel(ctx, gm); err != nil {
		t.Fatalf("UpsertGlobalModel: %v", err)
	}
	gotModel, err := repo.GetGlobalModel(ctx, gm.ID)
	if err != nil {
		t.Fatalf("GetGlobalModel: %v", err)
	}
	if gotModel.CacheWriteCostMicrosPer1M != gm.CacheWriteCostMicrosPer1M ||
		gotModel.ImageCostMicrosBase != gm.ImageCostMicrosBase ||
		gotModel.AudioTTSCostMicrosPer1KChars != gm.AudioTTSCostMicrosPer1KChars ||
		len(gotModel.SupportedOperations) != 2 {
		t.Fatalf("global model round-trip mismatch: got=%+v want=%+v", gotModel, gm)
	}

	org := &domain.Organization{
		ID:       "org-baseline-pg-roundtrip",
		Name:     "Baseline PG Roundtrip",
		Slug:     "baseline-pg-roundtrip",
		IsActive: true,
	}
	if err := repo.CreateOrganization(ctx, org); err != nil {
		t.Fatalf("CreateOrganization: %v", err)
	}

	verifyGuardrailRoundTrip(t, ctx, pool, repo, org.ID)
	verifyMCPRuntimeSettingsRoundTrip(t, ctx, pool, repo)
	verifyKEKRotationRoundTrip(t, ctx, repo, org.ID)
}

func verifyGuardrailRoundTrip(t *testing.T, ctx context.Context, pool *pgxpool.Pool, repo *PostgresRepository, orgID string) {
	t.Helper()
	pol := &domain.GuardrailPolicy{
		OrgID:                    orgID,
		Mode:                     domain.GuardrailModeEnforce,
		ScanAllRoles:             true,
		EnablePromptInjection:    true,
		PromptInjectionAction:    domain.GuardrailActionBlock,
		EnablePIIDetection:       true,
		PIIAction:                domain.GuardrailActionRedact,
		EnableSecretDetection:    true,
		SecretAction:             domain.GuardrailActionAudit,
		BlockedKeywords:          []string{"forbidden"},
		RedactOutputPII:          true,
		EnableToxicityFilter:     true,
		ToxicityAction:           domain.GuardrailActionRedact,
		ToxicityThreshold:        "low",
		EnabledContentCategories: []string{"bias", "harm_toxic_abuse"},
		ContentExceptions:        []string{"medical_term"},
	}
	if err := repo.SetGuardrailPolicy(ctx, pol); err != nil {
		t.Fatalf("SetGuardrailPolicy: %v", err)
	}

	freshRepo, err := NewPostgresRepository(ctx, pool)
	if err != nil {
		t.Fatalf("NewPostgresRepository fresh: %v", err)
	}
	gotPol, err := freshRepo.GetGuardrailPolicy(ctx, orgID)
	if err != nil || gotPol == nil {
		t.Fatalf("GetGuardrailPolicy: got=%+v err=%v", gotPol, err)
	}
	if !gotPol.EnableToxicityFilter ||
		gotPol.ToxicityAction != domain.GuardrailActionRedact ||
		gotPol.ToxicityThreshold != "low" ||
		!reflect.DeepEqual(gotPol.EnabledContentCategories, []string{"bias", "harm_toxic_abuse"}) ||
		!reflect.DeepEqual(gotPol.ContentExceptions, []string{"medical_term"}) {
		t.Fatalf("guardrail policy round-trip mismatch: got=%+v want=%+v", gotPol, pol)
	}

	if err := repo.SetGuardrailPolicy(ctx, &domain.GuardrailPolicy{OrgID: orgID}); err != nil {
		t.Fatalf("SetGuardrailPolicy nil slices: %v", err)
	}
	gotNilPol, err := freshRepo.GetGuardrailPolicy(ctx, orgID)
	if err != nil {
		t.Fatalf("GetGuardrailPolicy nil slices: %v", err)
	}
	if gotNilPol.ToxicityAction != domain.GuardrailActionBlock || gotNilPol.ToxicityThreshold != "medium" ||
		gotNilPol.BlockedKeywords == nil || gotNilPol.EnabledContentCategories == nil || gotNilPol.ContentExceptions == nil {
		t.Fatalf("unexpected default normalization for nil-slice GuardrailPolicy: %+v", gotNilPol)
	}
}

func verifyMCPRuntimeSettingsRoundTrip(t *testing.T, ctx context.Context, pool *pgxpool.Pool, repo *PostgresRepository) {
	t.Helper()
	freshRepo, err := NewPostgresRepository(ctx, pool)
	if err != nil {
		t.Fatalf("NewPostgresRepository fresh for MCP settings: %v", err)
	}
	if err := repo.UpdateMCPRuntimeSettings(ctx, &domain.MCPRuntimeSettings{
		ActiveProtocolVersion:  domain.MCPProtocolVersion20250326,
		StrictSchemaValidation: true,
		UpdatedBy:              "pg-live-test",
	}); err != nil {
		t.Fatalf("UpdateMCPRuntimeSettings: %v", err)
	}
	rsReloaded, err := freshRepo.GetMCPRuntimeSettings(ctx)
	if err != nil {
		t.Fatalf("GetMCPRuntimeSettings reloaded: %v", err)
	}
	if rsReloaded.ActiveProtocolVersion != domain.MCPProtocolVersion20250326 || !rsReloaded.StrictSchemaValidation || rsReloaded.UpdatedBy != "pg-live-test" {
		t.Fatalf("reloaded MCP runtime settings mismatch: %+v", rsReloaded)
	}
	if err := freshRepo.UpdateMCPRuntimeSettings(ctx, &domain.MCPRuntimeSettings{
		ActiveProtocolVersion:  domain.MCPProtocolVersion20260728,
		StrictSchemaValidation: false,
		UpdatedBy:              "system",
	}); err != nil {
		t.Fatalf("restore default MCP runtime settings: %v", err)
	}
}

func verifyKEKRotationRoundTrip(t *testing.T, ctx context.Context, repo *PostgresRepository, orgID string) {
	t.Helper()
	if err := repo.CreateVirtualKey(ctx, &domain.VirtualKey{
		ID:            "vk_live_staged_1",
		OrgID:         orgID,
		Name:          "live-staged-kek",
		KeyPrefix:     "sk-gw-lvk",
		KeyHash:       "hash-live-kek-active",
		StagedKeyHash: "hash-live-kek-staged",
		StagedKeyDEK:  "live-old-staged-dek",
		IsActive:      true,
	}); err != nil {
		t.Fatalf("CreateVirtualKey(live staged): %v", err)
	}
	liveSum, err := repo.RotateKEKsTransactionally(ctx, func(batch KEKRotationBatch) (KEKRotationBatch, error) {
		var out KEKRotationBatch
		for _, vk := range batch.StagedVirtualKeys {
			cp := *vk
			cp.StagedKeyDEK = "live-new-staged-dek"
			out.StagedVirtualKeys = append(out.StagedVirtualKeys, &cp)
		}
		return out, nil
	})
	if err != nil || liveSum.StagedVirtualKeysRewrapped != 1 {
		t.Fatalf("RotateKEKsTransactionally(staged_key_dek) failed: %+v err=%v", liveSum, err)
	}
	liveVK, err := repo.GetVirtualKeyByID(ctx, "vk_live_staged_1")
	if err != nil || liveVK.StagedKeyDEK != "live-new-staged-dek" || liveVK.CreatedAt.IsZero() {
		t.Fatalf("expected updated staged_key_dek and non-zero CreatedAt, got vk=%+v err=%v", liveVK, err)
	}
}
