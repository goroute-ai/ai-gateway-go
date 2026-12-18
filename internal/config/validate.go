package config

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/redaction"
)

// Validate normalizes defaults and checks all configuration invariants across
// providers, routing, FinOps, server limits, authentication, network policy,
// MCP/A2A bindings, and guardrails.
func (c *Config) Validate() error {
	c.applyProviderAndCacheDefaults()

	validators := []func() error{
		c.validateStorage,
		c.validateCache,
		c.validateRouterAndModelList,
		c.validateFinOpsAndTracing,
		c.validateServer,
		c.validateBatch,
		c.validateAuth,
		c.validateNetworkSecurity,
		c.validateMCPAndA2A,
		c.validateGuardrails,
		c.validateOrchestrator,
	}
	for _, fn := range validators {
		if err := fn(); err != nil {
			return err
		}
	}
	return nil
}

func (c *Config) validateStorage() error {
	switch c.Storage.Mode {
	case "memory":
		if c.isNonDevEnvironment() && !c.Storage.AllowUnsafeMemoryInProduction {
			return fmt.Errorf("security violation: storage.mode=memory in %q requires storage.allow_unsafe_memory_in_production=true", c.effectiveEnvironment())
		}
	case "postgres":
		if strings.TrimSpace(c.Storage.PostgresDSN) == "" {
			return errors.New("storage.mode=postgres requires storage.postgres_dsn")
		}
		requireVerifiedTLS := c.isNonDevEnvironment() && !c.Storage.AllowInsecurePostgresTLS
		if err := validatePostgresDSNSyntaxAndTLS(c.Storage.PostgresDSN, requireVerifiedTLS); err != nil {
			return err
		}
	default:
		return fmt.Errorf("unsupported storage.mode %q: expected memory or postgres", c.Storage.Mode)
	}
	return c.validateRedisSecurity()
}

// validatePostgresDSNSyntaxAndTLS performs pure-stdlib syntax and sslmode verification
// without importing jackc/pgx. Full driver/TLS-file verification also runs in
// storage.ValidatePostgresDSN at server and SDK startup.
func validatePostgresDSNSyntaxAndTLS(rawDSN string, requireVerifiedTLS bool) error {
	dsn := strings.TrimSpace(rawDSN)
	if dsn == "" {
		return errors.New("storage.mode=postgres requires storage.postgres_dsn")
	}

	var (
		sslMode string
		hasMode bool
		err     error
	)
	lower := strings.ToLower(dsn)
	if strings.HasPrefix(lower, "postgres://") || strings.HasPrefix(lower, "postgresql://") {
		sslMode, hasMode, err = parsePostgresURLSSLMode(dsn)
	} else {
		sslMode, hasMode, err = parsePostgresKVSSLMode(dsn)
	}
	if err != nil {
		return errors.New("invalid storage.postgres_dsn: check PostgreSQL connection parameters and TLS files")
	}
	if !hasMode {
		sslMode = strings.TrimSpace(os.Getenv("PGSSLMODE"))
	}
	normMode := strings.ToLower(strings.TrimSpace(sslMode))
	if normMode != "" {
		switch normMode {
		case "disable", "allow", "prefer", "require", "verify-ca", "verify-full":
		default:
			return errors.New("invalid storage.postgres_dsn: check PostgreSQL connection parameters and TLS files")
		}
	}
	if requireVerifiedTLS && normMode != "verify-ca" && normMode != "verify-full" {
		return postgresTLSRequired()
	}
	return nil
}

func parsePostgresURLSSLMode(dsn string) (string, bool, error) {
	u, err := url.Parse(dsn)
	if err != nil {
		return "", false, err
	}
	q := u.Query()
	for k, vals := range q {
		if strings.EqualFold(k, "sslmode") && len(vals) > 0 {
			return strings.TrimSpace(vals[len(vals)-1]), true, nil
		}
	}
	return "", false, nil
}

func isKVSpace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\r'
}

func skipKVSpaces(s string, i int) int {
	for i < len(s) && isKVSpace(s[i]) {
		i++
	}
	return i
}

func skipKVInlineSpaces(s string, i int) int {
	for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
		i++
	}
	return i
}

func parsePostgresKVSSLMode(dsn string) (string, bool, error) {
	var (
		sslMode string
		hasMode bool
	)
	i := 0
	n := len(dsn)
	for i < n {
		i = skipKVSpaces(dsn, i)
		if i >= n {
			break
		}
		keyStart := i
		for i < n && dsn[i] != '=' && !isKVSpace(dsn[i]) {
			i++
		}
		key := dsn[keyStart:i]
		i = skipKVInlineSpaces(dsn, i)
		if key == "" || i >= n || dsn[i] != '=' {
			return "", false, errors.New("invalid keyword/value pair")
		}
		i = skipKVInlineSpaces(dsn, i+1)
		val, nextIdx, err := scanPostgresKVValue(dsn, i)
		if err != nil {
			return "", false, err
		}
		i = nextIdx
		if strings.EqualFold(key, "sslmode") {
			sslMode = val
			hasMode = true
		}
	}
	return sslMode, hasMode, nil
}

func scanPostgresKVValue(dsn string, start int) (string, int, error) {
	n := len(dsn)
	if start >= n {
		return "", start, nil
	}
	if dsn[start] == '\'' {
		var b strings.Builder
		i := start + 1
		for i < n {
			if dsn[i] == '\\' && i+1 < n {
				b.WriteByte(dsn[i+1])
				i += 2
				continue
			}
			if dsn[i] == '\'' {
				return b.String(), i + 1, nil
			}
			b.WriteByte(dsn[i])
			i++
		}
		return "", n, errors.New("unterminated single-quoted value")
	}
	var b strings.Builder
	i := start
	for i < n && dsn[i] != ' ' && dsn[i] != '\t' && dsn[i] != '\n' && dsn[i] != '\r' {
		if dsn[i] == '\\' && i+1 < n {
			b.WriteByte(dsn[i+1])
			i += 2
			continue
		}
		b.WriteByte(dsn[i])
		i++
	}
	return b.String(), i, nil
}

func postgresTLSRequired() error {
	return errors.New("storage.postgres_dsn requires verified PostgreSQL TLS (sslmode=verify-full or verify-ca); set storage.allow_insecure_postgres_tls only for temporary compatibility")
}

// validateRedisSecurity enforces Redis TLS configuration shape and requires
// verified TLS for the Redis state fabric outside development and test.
func (c *Config) validateRedisSecurity() error {
	tlsCfg := c.Storage.RedisTLS
	if (strings.TrimSpace(tlsCfg.CertFile) == "") != (strings.TrimSpace(tlsCfg.KeyFile) == "") {
		return errors.New("invalid storage.redis_tls configuration: storage.redis_tls.cert_file and storage.redis_tls.key_file must both be set")
	}
	addrs := append([]string(nil), c.Storage.RedisAddrs...)
	if len(addrs) == 0 && strings.TrimSpace(c.Storage.RedisAddr) != "" {
		addrs = []string{strings.TrimSpace(c.Storage.RedisAddr)}
	}
	if len(addrs) == 0 {
		return nil
	}
	explicit := c.storageRedisExplicit || tlsCfg.Enabled || len(c.Storage.RedisAddrs) > 0 ||
		(strings.TrimSpace(c.Storage.RedisAddr) != "" && strings.TrimSpace(c.Storage.RedisAddr) != Default().Storage.RedisAddr)
	if !explicit {
		return nil
	}
	if !c.isNonDevEnvironment() || c.Storage.AllowInsecureRedisTLS {
		return nil
	}
	return validateRedisTLSAddrs("storage", addrs, tlsCfg.Enabled, "storage.redis_tls.enabled=true", "storage.allow_insecure_redis_tls", c.effectiveEnvironment())
}

func validateRedisTLSAddrs(scope string, addrs []string, tlsEnabled bool, tlsFlag, optOutFlag, env string) error {
	for _, addr := range addrs {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(addr)), "redis://") {
			return fmt.Errorf("security violation: %s Redis address %q uses plaintext redis:// in %q environment; use rediss:// or %s, or set %s only for temporary compatibility", scope, sanitizeRedisAddrForError(addr), env, tlsFlag, optOutFlag)
		}
	}
	if tlsEnabled {
		return nil
	}
	for _, addr := range addrs {
		if !strings.HasPrefix(strings.ToLower(strings.TrimSpace(addr)), "rediss://") {
			return fmt.Errorf("security violation: %s Redis address %q requires TLS in %q environment; use rediss:// or %s (or set %s only for temporary compatibility)", scope, sanitizeRedisAddrForError(addr), env, tlsFlag, optOutFlag)
		}
	}
	return nil
}

// sanitizeRedisAddrForError strips embedded credentials/query parameters from
// Redis URLs before emitting configuration validation errors.
func sanitizeRedisAddrForError(addr string) string {
	trimmed := strings.TrimSpace(addr)
	if strings.Contains(trimmed, "://") {
		return redaction.URL(trimmed)
	}
	return redaction.ScrubSecrets(trimmed)
}

// validateOrchestrator rejects invalid tool-loop spend caps.
func (c *Config) validateOrchestrator() error {
	if c.Orchestrator.MaxSpendMicros < 0 {
		return fmt.Errorf("invalid orchestrator.max_spend_micros: %d (must be >= 0)", c.Orchestrator.MaxSpendMicros)
	}
	return nil
}

// validateBatch normalizes durable batch worker defaults and enforces the
// multi-replica shared-storage requirement for durable leased workers.
func (c *Config) validateBatch() error {
	if c.Batch.WorkerCount <= 0 {
		c.Batch.WorkerCount = 4
	}
	if c.Batch.WorkerCount > 64 {
		c.Batch.WorkerCount = 64
	}
	if c.Batch.MaxConcurrentPerOrg < 0 {
		return fmt.Errorf("invalid batch.max_concurrent_per_org: %d", c.Batch.MaxConcurrentPerOrg)
	}
	if c.Batch.MaxConcurrentPerOrg == 0 {
		c.Batch.MaxConcurrentPerOrg = 2
	}
	if c.Batch.LeaseDuration <= 0 {
		c.Batch.LeaseDuration = 60 * time.Second
	}
	if c.Batch.LeaseDuration < time.Second {
		c.Batch.LeaseDuration = time.Second
	}
	if c.Batch.MaxOutputBytes <= 0 {
		c.Batch.MaxOutputBytes = 128 << 20
	}
	if c.Batch.DurableWorkers && c.Storage.Mode == "postgres" && c.isNonDevEnvironment() {
		if strings.TrimSpace(c.Server.FileStorageDir) == "" && !c.Batch.AllowLocalStorageMultiReplica {
			return fmt.Errorf("security violation: batch.durable_workers in %q requires server.file_storage_dir on shared RWX storage (or an object-store backend); set batch.allow_local_storage_multi_replica=true only for a single-replica deployment", c.effectiveEnvironment())
		}
	}
	return nil
}

func (c *Config) applyProviderAndCacheDefaults() {
	c.applyProviderAndRuntimeDefaults()
	c.applyCacheDefaults()
}

func (c *Config) applyProviderAndRuntimeDefaults() {
	if c.Providers.RequestTimeout <= 0 {
		c.Providers.RequestTimeout = 2 * time.Minute
	}
	if c.Providers.ResponseHeaderTimeout <= 0 {
		c.Providers.ResponseHeaderTimeout = 2 * time.Minute
	}
	if c.Providers.StreamIdleTimeout <= 0 {
		c.Providers.StreamIdleTimeout = 2 * time.Minute
	}
	if c.Providers.MaxIdleConns <= 0 {
		c.Providers.MaxIdleConns = 256
	}
	if c.Providers.MaxIdleConnsPerHost <= 0 {
		c.Providers.MaxIdleConnsPerHost = 64
	}
	if c.Providers.MaxConnsPerHost <= 0 {
		c.Providers.MaxConnsPerHost = 256
	}
	if c.Server.MaxResponseStreamBytes <= 0 {
		c.Server.MaxResponseStreamBytes = 4 * 1024 * 1024
	}
	if c.Server.MaxResponseToolItems <= 0 {
		c.Server.MaxResponseToolItems = 64
	}
	if c.Realtime.MaxSessionDuration <= 0 {
		c.Realtime.MaxSessionDuration = 30 * time.Minute
	}
	if c.Realtime.IdleTimeout <= 0 {
		c.Realtime.IdleTimeout = 5 * time.Minute
	}
	if c.Realtime.WriteTimeout <= 0 {
		c.Realtime.WriteTimeout = 10 * time.Second
	}
	if c.Realtime.PingInterval <= 0 {
		c.Realtime.PingInterval = 30 * time.Second
	}
	if c.Router.MaxModelAliases <= 0 {
		c.Router.MaxModelAliases = 8
	}
	if c.Router.MinHedgeDelayMs <= 0 {
		c.Router.MinHedgeDelayMs = 250
	}
}

func (c *Config) applyCacheDefaults() {
	c.Cache.Type = strings.ToLower(strings.TrimSpace(c.Cache.Type))
	if c.Cache.Type == "" {
		c.Cache.Type = CacheTypeLocal
	}
	if c.Cache.MaxEntries <= 0 && c.Cache.MaxL1Entries > 0 {
		c.Cache.MaxEntries = c.Cache.MaxL1Entries
	}
	if c.Cache.MaxEntries <= 0 {
		c.Cache.MaxEntries = 4096
	}
	if c.Cache.MaxItemBytes <= 0 {
		c.Cache.MaxItemBytes = 1 << 20
	}
	if c.Cache.MaxBytes <= 0 {
		c.Cache.MaxBytes = 64 << 20
	}
	if c.Cache.DefaultTTL <= 0 {
		c.Cache.DefaultTTL = time.Hour
	}
	c.Cache.Namespace = strings.TrimSpace(c.Cache.Namespace)
	if c.Cache.Namespace == "" {
		c.Cache.Namespace = "gw:cache"
	}
	if c.Cache.ExcludedCallTypes == nil {
		c.Cache.ExcludedCallTypes = []string{"embedding"}
	}
	if c.Cache.Semantic.SimilarityThreshold == 0 {
		c.Cache.Semantic.SimilarityThreshold = 0.90
	}
	c.Cache.Semantic.IndexName = strings.TrimSpace(c.Cache.Semantic.IndexName)
	if c.Cache.Semantic.IndexName == "" {
		c.Cache.Semantic.IndexName = "gw_semantic_cache_idx"
	}
	c.Cache.Semantic.VectorAlgorithm = strings.ToUpper(strings.TrimSpace(c.Cache.Semantic.VectorAlgorithm))
	if c.Cache.Semantic.VectorAlgorithm == "" {
		c.Cache.Semantic.VectorAlgorithm = VectorAlgorithmHNSW
	}
	if c.Cache.Semantic.EmbeddingTimeout <= 0 {
		c.Cache.Semantic.EmbeddingTimeout = 2 * time.Second
	}
	if c.Cache.Semantic.MaxMessages == 0 {
		c.Cache.Semantic.MaxMessages = 4
	}
	if c.Cache.Semantic.MaxInputChars <= 0 {
		c.Cache.Semantic.MaxInputChars = 8000
	}
}

func (c *Config) validateCache() error {
	switch c.Cache.Type {
	case CacheTypeLocal, CacheTypeRedis, CacheTypeRedisSemantic:
	default:
		return fmt.Errorf("invalid cache.type %q (must be \"local\", \"redis\", or \"redis-semantic\")", c.Cache.Type)
	}
	if isUnresolvedEnvReference(c.Storage.RedisPass) {
		return errors.New("storage.redis_pass contains an unresolved environment variable reference")
	}
	if isUnresolvedEnvReference(c.Cache.RedisPass) {
		return errors.New("cache.redis_pass contains an unresolved environment variable reference")
	}
	if !c.Cache.Enabled {
		return nil
	}
	cacheAddrs := append([]string(nil), c.Cache.RedisAddrs...)
	if len(cacheAddrs) == 0 && strings.TrimSpace(c.Cache.RedisAddr) != "" {
		cacheAddrs = []string{strings.TrimSpace(c.Cache.RedisAddr)}
	}
	if err := c.validateCacheRedisTLS(cacheAddrs); err != nil {
		return err
	}
	hasRedis := len(cacheAddrs) > 0 ||
		strings.TrimSpace(c.Storage.RedisAddr) != "" || len(c.Storage.RedisAddrs) > 0
	if (c.Cache.Type == CacheTypeRedis || c.Cache.Type == CacheTypeRedisSemantic) && !hasRedis {
		return fmt.Errorf("cache.type=%q requires cache.redis_addr/redis_addrs or storage.redis_addr/redis_addrs", c.Cache.Type)
	}
	if c.Cache.Type == CacheTypeRedisSemantic {
		return c.validateSemanticCache()
	}
	return nil
}

func (c *Config) validateCacheRedisTLS(cacheAddrs []string) error {
	cacheHasCustomTLS := strings.TrimSpace(c.Cache.RedisTLSCAFile) != "" ||
		strings.TrimSpace(c.Cache.RedisTLSCertFile) != "" ||
		strings.TrimSpace(c.Cache.RedisTLSKeyFile) != "" ||
		strings.TrimSpace(c.Cache.RedisTLSServerName) != ""
	if (strings.TrimSpace(c.Cache.RedisTLSCertFile) != "") != (strings.TrimSpace(c.Cache.RedisTLSKeyFile) != "") {
		return errors.New("cache.redis_tls_cert_file and cache.redis_tls_key_file must both be set when configuring client TLS")
	}
	if caFile := strings.TrimSpace(c.Cache.RedisTLSCAFile); caFile != "" {
		if _, err := os.Stat(caFile); err != nil {
			return fmt.Errorf("cache.redis_tls_ca_file %q is not readable: %w", caFile, err)
		}
	}
	if certFile := strings.TrimSpace(c.Cache.RedisTLSCertFile); certFile != "" {
		if _, err := os.Stat(certFile); err != nil {
			return fmt.Errorf("cache.redis_tls_cert_file %q is not readable: %w", certFile, err)
		}
		keyFile := strings.TrimSpace(c.Cache.RedisTLSKeyFile)
		if _, err := os.Stat(keyFile); err != nil {
			return fmt.Errorf("cache.redis_tls_key_file %q is not readable: %w", keyFile, err)
		}
	}
	if len(cacheAddrs) > 0 && c.isNonDevEnvironment() && !c.Cache.AllowInsecureRedisTLS {
		return validateRedisTLSAddrs("cache", cacheAddrs, c.Cache.RedisTLS || cacheHasCustomTLS, "cache.redis_tls=true", "cache.allow_insecure_redis_tls", c.effectiveEnvironment())
	}
	return nil
}

func (c *Config) validateSemanticCache() error {
	if strings.TrimSpace(c.Cache.Semantic.EmbeddingModel) == "" {
		return fmt.Errorf("cache.semantic.embedding_model is required when cache.type=%q", CacheTypeRedisSemantic)
	}
	if c.Cache.Semantic.SimilarityThreshold <= 0 || c.Cache.Semantic.SimilarityThreshold > 1.0 {
		return fmt.Errorf("invalid cache.semantic.similarity_threshold %v (must be in (0, 1])", c.Cache.Semantic.SimilarityThreshold)
	}
	if c.Cache.Semantic.VectorAlgorithm != VectorAlgorithmHNSW && c.Cache.Semantic.VectorAlgorithm != VectorAlgorithmFLAT {
		return fmt.Errorf("invalid cache.semantic.vector_algorithm %q (must be \"HNSW\" or \"FLAT\")", c.Cache.Semantic.VectorAlgorithm)
	}
	if c.Cache.Semantic.MaxMessages < -1 {
		return fmt.Errorf("invalid cache.semantic.max_messages %d (must be >= -1; -1 disables the limit)", c.Cache.Semantic.MaxMessages)
	}
	return nil
}

func (c *Config) validateRouterAndModelList() error {
	if err := c.validateRouterCoreBounds(); err != nil {
		return err
	}
	if err := c.validateRouterAdvancedBounds(); err != nil {
		return err
	}
	return c.validateModelListEntries()
}

func (c *Config) validateRouterCoreBounds() error {
	if c.Router.MaxFallbackDepth < 0 {
		return fmt.Errorf("invalid router.max_fallback_depth: %d", c.Router.MaxFallbackDepth)
	}
	if c.Router.MaxFallbackDepth == 0 {
		c.Router.MaxFallbackDepth = 16
	}
	if c.Router.MaxStreamContinuations < 0 {
		return fmt.Errorf("invalid router.max_stream_continuations: %d", c.Router.MaxStreamContinuations)
	}
	if c.Router.MaxStreamContinuations == 0 {
		c.Router.MaxStreamContinuations = 1
	}
	if c.Router.HealthStalenessThreshold < 0 {
		return fmt.Errorf("invalid router.health_staleness_threshold: %s", c.Router.HealthStalenessThreshold)
	}
	if c.Router.RoutingSnapshotTTL < 0 {
		return fmt.Errorf("invalid router.routing_snapshot_ttl: %s", c.Router.RoutingSnapshotTTL)
	}
	if c.Router.SessionAffinityTTL < 0 {
		return fmt.Errorf("invalid router.session_affinity_ttl: %s", c.Router.SessionAffinityTTL)
	}
	if c.Router.SessionAffinityTTL == 0 {
		c.Router.SessionAffinityTTL = 30 * time.Minute
	}
	if c.Router.HedgeDelayMs < 0 {
		return fmt.Errorf("invalid router.hedge_delay_ms: %d", c.Router.HedgeDelayMs)
	}
	if c.Router.MaxHedgeConcurrency < 0 {
		return fmt.Errorf("invalid router.max_hedge_concurrency: %d", c.Router.MaxHedgeConcurrency)
	}
	if c.Router.MaxHedgeConcurrency == 0 {
		c.Router.MaxHedgeConcurrency = 2
	}
	return nil
}

func (c *Config) validateRouterAdvancedBounds() error {
	for prov, budget := range c.Router.ProviderBudgets {
		if budget < 0 {
			return fmt.Errorf("invalid router.provider_budgets[%q]: %d", prov, budget)
		}
	}
	if c.Router.Scheduler.MaxQueueDepth < 0 {
		return fmt.Errorf("invalid router.scheduler.max_queue_depth: %d", c.Router.Scheduler.MaxQueueDepth)
	}
	if c.Router.Scheduler.MaxWaitTime < 0 {
		return fmt.Errorf("invalid router.scheduler.max_wait_time: %s", c.Router.Scheduler.MaxWaitTime)
	}
	if c.Router.Scheduler.MaxParallelWaitMs < 0 {
		return fmt.Errorf("invalid router.scheduler.max_parallel_wait_ms: %d", c.Router.Scheduler.MaxParallelWaitMs)
	}
	if c.Router.LatencyTolerancePct < 0 || c.Router.LatencyTolerancePct > 1 {
		return fmt.Errorf("invalid router.latency_tolerance_pct: %v (must be in [0, 1])", c.Router.LatencyTolerancePct)
	}
	if c.Router.MaxHonoredRetryAfter < 0 {
		return fmt.Errorf("invalid router.max_honored_retry_after: %s", c.Router.MaxHonoredRetryAfter)
	}
	if c.Router.MaxHonoredRetryAfter == 0 {
		c.Router.MaxHonoredRetryAfter = 60 * time.Second
	}
	if c.Router.SemanticRouter.SimilarityThreshold < 0 || c.Router.SemanticRouter.SimilarityThreshold > 1 {
		return fmt.Errorf("invalid router.semantic_router.similarity_threshold: %v", c.Router.SemanticRouter.SimilarityThreshold)
	}
	if c.Router.Bandit.DefaultAlpha < 0 || c.Router.Bandit.DefaultBeta < 0 {
		return fmt.Errorf("invalid router.bandit priors: alpha=%v beta=%v", c.Router.Bandit.DefaultAlpha, c.Router.Bandit.DefaultBeta)
	}
	return nil
}

func (c *Config) validateModelListEntries() error {
	for i, entry := range c.ModelList {
		if entry.ModelParams.ITPM < 0 || entry.ModelParams.OTPM < 0 || entry.ModelParams.MaxParallelRequests < 0 {
			return fmt.Errorf("invalid model_list[%d] (%q): itpm, otpm, and max_parallel_requests must be non-negative", i, entry.ModelName)
		}
		for j, fb := range entry.SaturationFallbacks {
			if strings.TrimSpace(fb.GroupAliasOrID) == "" {
				return fmt.Errorf("invalid model_list[%d] (%q).saturation_fallbacks[%d]: target cannot be empty", i, entry.ModelName, j)
			}
		}
	}
	return nil
}

func (c *Config) validateFinOpsAndTracing() error {
	if err := c.validateFinOps(); err != nil {
		return err
	}
	if err := c.validateOTelConfig(); err != nil {
		return err
	}
	if err := c.validateAuditSIEM(); err != nil {
		return err
	}
	return c.validateProviderAndHealthTimeouts()
}

func (c *Config) validateFinOps() error {
	if err := c.validateRateLimitQuotaRecoveryMode(); err != nil {
		return err
	}
	if err := c.validateSoftBudgetWebhook(); err != nil {
		return err
	}
	if c.FinOps.SoftBudgetCooldownSec < 0 {
		return fmt.Errorf("invalid finops.soft_budget_cooldown_sec: %d", c.FinOps.SoftBudgetCooldownSec)
	}
	if c.FinOps.SoftBudgetCooldownSec == 0 {
		c.FinOps.SoftBudgetCooldownSec = 3600
	}
	if c.FinOps.BudgetExceededThrottlePct < 0 || c.FinOps.BudgetExceededThrottlePct > 1 {
		return fmt.Errorf("invalid finops.budget_exceeded_throttle_pct: %v (must be in [0, 1])", c.FinOps.BudgetExceededThrottlePct)
	}
	if c.FinOps.BudgetExceededThrottlePct == 0 {
		c.FinOps.BudgetExceededThrottlePct = 0.10
	}
	zeroCostMode := strings.ToLower(strings.TrimSpace(c.FinOps.AttestedZeroCostAdmission))
	if zeroCostMode == "" {
		zeroCostMode = "allow"
	}
	switch zeroCostMode {
	case "allow", "deny":
		c.FinOps.AttestedZeroCostAdmission = zeroCostMode
	default:
		return fmt.Errorf("invalid finops.attested_zero_cost_admission %q: must be allow or deny", c.FinOps.AttestedZeroCostAdmission)
	}
	if c.FinOps.SpendLogRetentionDays < 0 {
		return fmt.Errorf("invalid finops.spend_log_retention_days: %d (must be >= 0; 0 disables pruning)", c.FinOps.SpendLogRetentionDays)
	}
	if c.FinOps.MaxSummaryWindowDays < 0 {
		return fmt.Errorf("invalid finops.max_summary_window_days: %d (must be >= 0)", c.FinOps.MaxSummaryWindowDays)
	}
	if c.FinOps.MaxSummaryWindowDays == 0 {
		c.FinOps.MaxSummaryWindowDays = 90
	}
	if c.Audit.RetentionDays < 0 {
		return fmt.Errorf("invalid audit.retention_days: %d (must be >= 0; 0 disables pruning)", c.Audit.RetentionDays)
	}
	return nil
}

func (c *Config) validateRateLimitQuotaRecoveryMode() error {
	switch mode := strings.ToLower(strings.TrimSpace(c.RateLimit.QuotaRecoveryMode)); mode {
	case "", "multi_stage":
		c.RateLimit.QuotaRecoveryMode = "multi_stage"
	case "off", "all":
		c.RateLimit.QuotaRecoveryMode = mode
	default:
		return fmt.Errorf("unsupported rate_limit.quota_recovery_mode %q: expected off, multi_stage, or all", mode)
	}
	return nil
}

func (c *Config) validateSoftBudgetWebhook() error {
	rawWebhook := strings.TrimSpace(c.FinOps.SoftBudgetWebhookURL)
	if rawWebhook == "" {
		return nil
	}
	u, err := url.Parse(rawWebhook)
	if err != nil || (u.Scheme != schemeHTTP && u.Scheme != schemeHTTPS) || u.Host == "" {
		return fmt.Errorf("invalid finops.soft_budget_webhook_url %q: must be a valid http or https URL", c.FinOps.SoftBudgetWebhookURL)
	}
	if err := requireHTTPSInNonDev(rawWebhook, "finops.soft_budget_webhook_url", c.isNonDevEnvironment(), c.effectiveEnvironment()); err != nil {
		return err
	}
	c.FinOps.SoftBudgetWebhookURL = rawWebhook
	return nil
}

func (c *Config) validateAuditSIEM() error {
	if isUnresolvedEnvReference(c.Audit.SIEMWebhook.Secret) {
		return errors.New("audit.siem_webhook.secret contains an unresolved environment variable reference")
	}
	if isUnresolvedEnvReference(c.Audit.SIEMWebhook.AuthHeader) {
		return errors.New("audit.siem_webhook.auth_header contains an unresolved environment variable reference")
	}
	siemURL := strings.TrimSpace(c.Audit.SIEMWebhook.URL)
	if !c.Audit.SIEMWebhook.Enabled && siemURL == "" {
		return nil
	}
	if siemURL == "" {
		return errors.New("audit.siem_webhook.url is required when audit.siem_webhook.enabled is true")
	}
	u, err := url.Parse(siemURL)
	if err != nil || (u.Scheme != schemeHTTP && u.Scheme != schemeHTTPS) || strings.TrimSpace(u.Host) == "" {
		return errors.New("audit.siem_webhook.url must be a valid http or https URL with a non-empty host")
	}
	if u.User != nil {
		return errors.New("audit.siem_webhook.url must not contain embedded userinfo credentials; configure audit.siem_webhook.auth_header or secret instead")
	}
	if u.RawQuery != "" || u.ForceQuery {
		return errors.New("audit.siem_webhook.url must not contain query parameters; configure audit.siem_webhook.auth_header or secret instead")
	}
	return requireHTTPSInNonDev(siemURL, "audit.siem_webhook.url", c.isNonDevEnvironment(), c.effectiveEnvironment())
}

func (c *Config) validateProviderAndHealthTimeouts() error {
	if c.Providers.StreamFirstTokenTimeout < 0 {
		return fmt.Errorf("invalid providers.stream_first_token_timeout: %v", c.Providers.StreamFirstTokenTimeout)
	}
	if c.Providers.StreamTotalTimeout < 0 {
		return fmt.Errorf("invalid providers.stream_total_timeout: %v", c.Providers.StreamTotalTimeout)
	}
	if c.Health.ProbeInterval < 0 {
		return fmt.Errorf("invalid health.probe_interval: %v", c.Health.ProbeInterval)
	}
	if c.Health.ProbeInterval == 0 {
		c.Health.ProbeInterval = 60 * time.Second
	}
	if c.Health.ProbeTimeout < 0 {
		return fmt.Errorf("invalid health.probe_timeout: %v", c.Health.ProbeTimeout)
	}
	if c.Health.ProbeTimeout == 0 {
		c.Health.ProbeTimeout = 5 * time.Second
	}
	return nil
}

func (c *Config) validateServer() error {
	if err := c.validateServerHTTPSettings(); err != nil {
		return err
	}
	if err := c.validateServerCORSOrigins(); err != nil {
		return err
	}
	if c.Server.GRPCPort < 0 || c.Server.GRPCPort > 65535 {
		return fmt.Errorf("invalid server.grpc_port: %d", c.Server.GRPCPort)
	}
	if err := c.validateGRPCServer(); err != nil {
		return err
	}
	if err := c.validateServerLimits(); err != nil {
		return err
	}
	return validateTrustedRealIPHeader(c.Server.TrustedRealIPHeader)
}

func (c *Config) validateServerHTTPSettings() error {
	if c.Server.Port <= 0 || c.Server.Port > 65535 {
		return fmt.Errorf("invalid server.port: %d", c.Server.Port)
	}
	strictJSON := strings.ToLower(strings.TrimSpace(c.Server.AdminStrictJSON))
	switch strictJSON {
	case "":
		strictJSON = "warn"
	case "off", "warn", "enforce":
	default:
		return fmt.Errorf("invalid server.admin_strict_json %q: must be \"off\", \"warn\", or \"enforce\"", c.Server.AdminStrictJSON)
	}
	c.Server.AdminStrictJSON = strictJSON
	if c.Server.DrainDelay < 0 {
		return fmt.Errorf("invalid server.drain_delay %s: must be non-negative", c.Server.DrainDelay)
	}
	if c.Server.DrainDelay > 60*time.Second {
		return fmt.Errorf("invalid server.drain_delay %s: must be <= 60s", c.Server.DrainDelay)
	}
	return c.validateServerPublicOriginAndHosts()
}

func (c *Config) validateServerPublicOriginAndHosts() error {
	if rawBase := strings.TrimSpace(c.Server.PublicBaseURL); rawBase != "" {
		u, err := url.Parse(rawBase)
		if err != nil || (u.Scheme != schemeHTTP && u.Scheme != schemeHTTPS) || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			return fmt.Errorf("invalid server.public_base_url %q: must be an http or https origin without credentials, query, or fragment", c.Server.PublicBaseURL)
		}
		if u.Path != "" && u.Path != "/" {
			return fmt.Errorf("invalid server.public_base_url %q: must not include a path", c.Server.PublicBaseURL)
		}
		c.Server.PublicBaseURL = strings.TrimRight(rawBase, "/")
	}
	if len(c.Server.AllowedHosts) > 0 {
		normalizedHosts := make([]string, 0, len(c.Server.AllowedHosts))
		for _, rawHost := range c.Server.AllowedHosts {
			host, err := validateAllowedHostEntry(rawHost)
			if err != nil {
				return fmt.Errorf("invalid server.allowed_hosts entry %q: %w", rawHost, err)
			}
			normalizedHosts = append(normalizedHosts, host)
		}
		c.Server.AllowedHosts = normalizedHosts
	}
	return nil
}

func (c *Config) validateServerCORSOrigins() error {
	for i, rawOrigin := range c.Server.CORSAllowedOrigins {
		origin := strings.TrimSpace(rawOrigin)
		if origin == "" {
			continue
		}
		if strings.EqualFold(origin, "null") {
			return errors.New("security violation: server.cors_allowed_origins cannot contain \"null\" origin")
		}
		if origin == "*" {
			if c.Server.CORSAllowCredentials {
				return errors.New("security violation: server.cors_allow_credentials cannot be true when server.cors_allowed_origins contains \"*\"")
			}
			if c.isNonDevEnvironment() {
				return fmt.Errorf("security violation: server.cors_allowed_origins cannot contain wildcard \"*\" in %q environment", c.effectiveEnvironment())
			}
			c.Server.CORSAllowedOrigins[i] = origin
			continue
		}
		u, err := url.Parse(origin)
		if err != nil || (u.Scheme != schemeHTTP && u.Scheme != schemeHTTPS) || u.Hostname() == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
			return fmt.Errorf("invalid server.cors_allowed_origins entry %q: must be an http or https origin (scheme://host[:port]) without path, query, or fragment", rawOrigin)
		}
		if c.isNonDevEnvironment() && u.Scheme != schemeHTTPS {
			return fmt.Errorf("security violation: server.cors_allowed_origins entry %q must use https in %q environment", rawOrigin, c.effectiveEnvironment())
		}
		c.Server.CORSAllowedOrigins[i] = origin
	}
	return nil
}

func (c *Config) validateServerLimits() error {
	if c.Server.MaxFileStorageBytesPerOrg < 0 {
		return fmt.Errorf("invalid server.max_file_storage_bytes_per_org: %d", c.Server.MaxFileStorageBytesPerOrg)
	}
	if c.Server.MaxConcurrentFileUploads < 0 {
		return fmt.Errorf("invalid server.max_concurrent_file_uploads: %d", c.Server.MaxConcurrentFileUploads)
	}
	if c.Server.MaxResponseStreamBytes < 0 {
		return fmt.Errorf("invalid server.max_response_stream_bytes: %d", c.Server.MaxResponseStreamBytes)
	}
	if c.Server.MaxResponseToolItems < 0 {
		return fmt.Errorf("invalid server.max_response_tool_items: %d", c.Server.MaxResponseToolItems)
	}
	if c.Realtime.MaxSessionDuration < 0 || c.Realtime.IdleTimeout < 0 || c.Realtime.WriteTimeout < 0 || c.Realtime.PingInterval < 0 {
		return errors.New("invalid realtime timeouts: must be non-negative")
	}
	if c.Router.MaxModelAliases < 0 {
		return fmt.Errorf("invalid router.max_model_aliases: %d", c.Router.MaxModelAliases)
	}
	if c.Router.MinHedgeDelayMs < 0 {
		return fmt.Errorf("invalid router.min_hedge_delay_ms: %d", c.Router.MinHedgeDelayMs)
	}
	if c.Router.TimeoutRetriesOverride != nil && *c.Router.TimeoutRetriesOverride < 0 {
		return fmt.Errorf("invalid router.timeout_retries: %d", *c.Router.TimeoutRetriesOverride)
	}
	return nil
}

func validateTrustedRealIPHeader(raw string) error {
	header := strings.TrimSpace(raw)
	if header == "" {
		return nil
	}
	if strings.EqualFold(header, "X-Forwarded-For") {
		return fmt.Errorf("invalid server.trusted_real_ip_header %q: X-Forwarded-For is already parsed right-to-left", raw)
	}
	for _, r := range header {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			continue
		}
		return fmt.Errorf("invalid server.trusted_real_ip_header %q: must be a single HTTP header token", raw)
	}
	return nil
}

func validateAllowedHostEntry(raw string) (string, error) {
	entry := strings.ToLower(strings.TrimSpace(raw))
	if entry == "" {
		return "", errors.New("must not be empty")
	}
	if strings.Contains(entry, "*") || strings.Contains(entry, "://") || strings.ContainsAny(entry, " \t\r\n/@\\?#") {
		return "", errors.New("must be a bare host or host:port without wildcards, scheme, credentials, path, query, or fragment")
	}
	u, err := url.Parse("http://" + entry)
	if err != nil || u.Host != entry || u.Hostname() == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("must be a valid host or host:port")
	}
	if strings.HasSuffix(entry, ":") {
		return "", errors.New("port must not be empty")
	}
	if portStr := u.Port(); portStr != "" {
		port, convErr := strconv.Atoi(portStr)
		if convErr != nil || port < 1 || port > 65535 {
			return "", fmt.Errorf("port %q must be between 1 and 65535", portStr)
		}
	}
	return entry, nil
}

func (c *Config) validateGRPCServer() error {
	certFile := strings.TrimSpace(c.Server.GRPCTLSCertFile)
	keyFile := strings.TrimSpace(c.Server.GRPCTLSKeyFile)
	if (certFile == "") != (keyFile == "") {
		return errors.New("invalid server gRPC TLS configuration: server.grpc_tls_cert_file and server.grpc_tls_key_file must both be set")
	}
	if c.Server.GRPCPort <= 0 {
		return nil
	}
	if !c.A2A.Enabled {
		return errors.New("invalid configuration: server.grpc_port cannot be enabled when a2a.enabled is false")
	}
	if c.isNonDevEnvironment() {
		env := c.effectiveEnvironment()
		if c.Server.GRPCAllowInsecureDev {
			return fmt.Errorf("security violation: server.grpc_allow_insecure_dev cannot be true in %q environment", env)
		}
		if certFile == "" || keyFile == "" {
			return fmt.Errorf("security violation: server.grpc_tls_cert_file and server.grpc_tls_key_file are required when server.grpc_port > 0 in %q environment", env)
		}
		return nil
	}
	if c.effectiveEnvironment() == "development" && certFile == "" && !c.Server.GRPCAllowInsecureDev {
		return errors.New("security violation: server.grpc_port in development requires TLS (server.grpc_tls_cert_file/server.grpc_tls_key_file) or explicit server.grpc_allow_insecure_dev=true")
	}
	return nil
}

func (c *Config) validateAuth() error {
	if err := c.validateAuthSessionAndRateLimits(); err != nil {
		return err
	}
	if err := c.validateAuthKeysAndRotation(); err != nil {
		return err
	}
	return c.validateAuthIdentityProviders()
}

func (c *Config) validateAuthSessionAndRateLimits() error {
	if c.Auth.SessionTTL <= 0 {
		c.Auth.SessionTTL = 24 * time.Hour
	}
	if c.Auth.CLILoginDefaultTTL <= 0 {
		c.Auth.CLILoginDefaultTTL = 24 * time.Hour
	}
	if c.Auth.CLILoginMaxTTL <= 0 {
		c.Auth.CLILoginMaxTTL = 30 * 24 * time.Hour
	}
	if c.Auth.CLILoginDefaultTTL > c.Auth.CLILoginMaxTTL {
		return fmt.Errorf("auth.cli_login_default_ttl (%s) cannot exceed auth.cli_login_max_ttl (%s)", c.Auth.CLILoginDefaultTTL, c.Auth.CLILoginMaxTTL)
	}
	if c.Auth.AuthStartRateLimitPerMin < 0 {
		return errors.New("auth.auth_start_rate_limit_per_min cannot be negative")
	}
	if c.Auth.AuthStartRateLimitPerMin == 0 {
		c.Auth.AuthStartRateLimitPerMin = 30
	}
	if c.Auth.AuthStartDegradedLimitPerMin < 0 {
		return errors.New("auth.auth_start_degraded_limit_per_min cannot be negative")
	}
	if c.Auth.PreAuthInvalidLimitPerMin < 0 {
		return errors.New("auth.pre_auth_invalid_limit_per_min cannot be negative")
	}
	if c.Auth.PreAuthInvalidLimitPerMin == 0 {
		c.Auth.PreAuthInvalidLimitPerMin = 30
	}
	return nil
}

func (c *Config) validateAuthKeysAndRotation() error {
	if isUnresolvedEnvReference(c.Auth.MasterAdminKey) {
		return errors.New("auth.master_admin_key contains an unresolved environment variable reference")
	}
	if isUnresolvedEnvReference(c.Auth.MasterEncryptionKey) {
		return errors.New("auth.master_encryption_key contains an unresolved environment variable reference")
	}
	if isUnresolvedEnvReference(c.Auth.SessionSecret) {
		return errors.New("auth.session_secret contains an unresolved environment variable reference")
	}
	if isUnresolvedEnvReference(c.Auth.Introspection.ClientSecret) {
		return errors.New("auth.introspection.client_secret contains an unresolved environment variable reference")
	}
	if len(c.Auth.MasterAdminKey) < 12 {
		return errors.New("auth.master_admin_key must be at least 12 characters")
	}
	if len(c.Auth.MasterEncryptionKey) < 32 {
		return errors.New("auth.master_encryption_key must be at least 32 bytes for AES-256-GCM")
	}
	if err := c.rejectKnownDefaultMasterKeys(); err != nil {
		return err
	}
	if trimmedSess := strings.TrimSpace(c.Auth.SessionSecret); trimmedSess != "" && len(trimmedSess) < 32 {
		return errors.New("auth.session_secret must be at least 32 bytes when configured")
	}
	for i, pk := range c.Auth.PreviousMasterEncryptionKeys {
		resolved := ResolveEnvValue(pk)
		if strings.TrimSpace(pk) == "" {
			continue
		}
		if len(resolved) < 32 {
			return fmt.Errorf("auth.previous_master_encryption_keys[%d] must be at least 32 bytes for AES-256-GCM", i)
		}
	}
	switch strings.ToLower(strings.TrimSpace(c.Auth.KeyRotationSink.Driver)) {
	case "", "webhook", "vault_kv2":
	default:
		return fmt.Errorf("invalid auth.key_rotation_sink.driver %q", c.Auth.KeyRotationSink.Driver)
	}
	if err := validateAuthKeyRotation(c.Auth); err != nil {
		return err
	}
	return c.validateProductionAuthSecrets()
}

func (c *Config) validateAuthIdentityProviders() error {
	if strings.TrimSpace(c.Auth.OIDCJWKSURL) != "" {
		if strings.TrimSpace(c.Auth.JWTIssuer) == "" {
			return errors.New("auth.jwt_issuer is required when OIDC authentication is enabled")
		}
		if strings.TrimSpace(c.Auth.JWTAudience) == "" {
			return errors.New("auth.jwt_audience is required when OIDC authentication is enabled")
		}
	}
	nonDev := c.isNonDevEnvironment()
	env := c.effectiveEnvironment()
	if err := validateOIDCIssuers(c.Auth.OIDCIssuers, nonDev, env); err != nil {
		return err
	}
	if err := validateSSOProviders(c.Auth.SSOProviders, c.Server.PublicBaseURL, nonDev, env); err != nil {
		return err
	}
	if err := validateIntrospectionConfig(c.Auth.Introspection, nonDev, env); err != nil {
		return err
	}
	if err := requireHTTPSInNonDev(c.Auth.OIDCJWKSURL, "auth.oidc_jwks_url", nonDev, env); err != nil {
		return err
	}
	if rawURL := strings.TrimSpace(c.Auth.ExternalAuthorizer.URL); rawURL != "" {
		u, err := url.Parse(rawURL)
		if err != nil || (u.Scheme != schemeHTTP && u.Scheme != schemeHTTPS) || u.Host == "" {
			return fmt.Errorf("invalid auth.external_authorizer.url %q: must be a valid http or https URL", c.Auth.ExternalAuthorizer.URL)
		}
		if err := requireHTTPSInNonDev(rawURL, "auth.external_authorizer.url", nonDev, env); err != nil {
			return err
		}
	}
	return nil
}

// requireHTTPSInNonDev enforces an https:// scheme for a configured endpoint in
// every environment other than development and test. An empty value is ignored.
func requireHTTPSInNonDev(raw, field string, nonDev bool, env string) error {
	if !nonDev {
		return nil
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	u, err := url.Parse(trimmed)
	if err != nil || !strings.EqualFold(u.Scheme, schemeHTTPS) || u.Hostname() == "" {
		return fmt.Errorf("security violation: %s must use https in %q environment", field, env)
	}
	return nil
}

// SHA-256 digests of retired publicly known default bootstrap keys.
// Comparing digests rejects the retired defaults in every environment without
// embedding plaintext key material in production source code.
var (
	bannedLegacyDefaultAdminDigest = [32]byte{
		0xc5, 0x1a, 0xc7, 0x40, 0xf4, 0x22, 0xa9, 0xbc,
		0xbe, 0x5e, 0x49, 0x9c, 0xc7, 0xd7, 0xae, 0x0b,
		0x5f, 0x3a, 0xfa, 0x61, 0x00, 0xb7, 0x98, 0x63,
		0xee, 0xa0, 0x5c, 0x0f, 0xb4, 0x0a, 0x04, 0x08,
	}
	bannedLegacyDefaultEncryptionDigest = [32]byte{
		0xa8, 0xae, 0x6e, 0x6e, 0xe9, 0x29, 0xab, 0xea,
		0x3a, 0xfc, 0xfc, 0x52, 0x58, 0xc8, 0xcc, 0xd6,
		0xf8, 0x52, 0x73, 0xe0, 0xd4, 0x62, 0x6d, 0x26,
		0xc7, 0x27, 0x9f, 0x32, 0x50, 0xf7, 0x7c, 0x8e,
	}
)

func (c *Config) rejectKnownDefaultMasterKeys() error {
	env := c.effectiveEnvironment()
	if sha256.Sum256([]byte(c.Auth.MasterAdminKey)) == bannedLegacyDefaultAdminDigest {
		return fmt.Errorf("security violation: auth.master_admin_key cannot be the default key in %q environment", env)
	}
	if sha256.Sum256([]byte(c.Auth.MasterEncryptionKey)) == bannedLegacyDefaultEncryptionDigest {
		return fmt.Errorf("security violation: auth.master_encryption_key cannot be the default key in %q environment", env)
	}
	return nil
}

func (c *Config) validateProductionAuthSecrets() error {
	env := c.effectiveEnvironment()
	if !c.isNonDevEnvironment() {
		return nil
	}
	if err := c.rejectKnownDefaultMasterKeys(); err != nil {
		return err
	}
	if isWeakOrPlaceholderSecret(c.Auth.MasterAdminKey) {
		return fmt.Errorf("security violation: auth.master_admin_key must not use a known placeholder, default, or low-entropy value in %q environment", env)
	}
	if isWeakOrPlaceholderSecret(c.Auth.MasterEncryptionKey) {
		return fmt.Errorf("security violation: auth.master_encryption_key must not use a known placeholder, default, or low-entropy value in %q environment", env)
	}
	if len(strings.TrimSpace(c.Auth.SessionSecret)) < 32 {
		return fmt.Errorf("security violation: auth.session_secret (GATEWAY_SESSION_SECRET) must be at least 32 bytes in %q environment", env)
	}
	if isWeakOrPlaceholderSecret(c.Auth.SessionSecret) {
		return fmt.Errorf("security violation: auth.session_secret (GATEWAY_SESSION_SECRET) must not use a known placeholder, default, or low-entropy value in %q environment", env)
	}
	if defaultVirtualKey := strings.TrimSpace(c.Auth.DefaultVirtualKey); defaultVirtualKey != "" {
		if len(defaultVirtualKey) < 32 {
			return fmt.Errorf("security violation: auth.default_virtual_key must be at least 32 high-entropy characters in %q environment", env)
		}
		if isWeakOrPlaceholderSecret(defaultVirtualKey) {
			return fmt.Errorf("security violation: auth.default_virtual_key must not use a known placeholder, default, or low-entropy value in %q environment", env)
		}
	}
	// Key separation: every configured bootstrap secret must be pairwise distinct.
	// Compare SHA-256 digests so raw key material never appears in error messages.
	secrets := []struct {
		name string
		val  string
	}{
		{"auth.master_admin_key", c.Auth.MasterAdminKey},
		{"auth.master_encryption_key", c.Auth.MasterEncryptionKey},
		{"auth.session_secret", c.Auth.SessionSecret},
		{"auth.default_virtual_key", c.Auth.DefaultVirtualKey},
	}
	seen := make(map[[32]byte]string, len(secrets))
	for _, secret := range secrets {
		value := strings.TrimSpace(secret.val)
		if value == "" {
			continue
		}
		digest := sha256.Sum256([]byte(value))
		if earlier, exists := seen[digest]; exists {
			return fmt.Errorf("security violation: %s must be distinct from %s in %q environment", secret.name, earlier, env)
		}
		seen[digest] = secret.name
	}
	return nil
}

// isWeakOrPlaceholderSecret reports whether a bootstrap secret matches a known
// placeholder marker or is trivially low-entropy (for example all one character).
func isWeakOrPlaceholderSecret(value string) bool {
	lower := strings.ToLower(strings.TrimSpace(value))
	for _, marker := range []string{
		"changeme", "change-me", "change_me", "placeholder", "example",
		"default", "password", "sk-dev-", "notsecret", "insecure", "test-key",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	if lower == "" {
		return true
	}
	first := lower[0]
	allSame := true
	for i := 1; i < len(lower); i++ {
		if lower[i] != first {
			allSame = false
			break
		}
	}
	return allSame
}

func isAllowedOIDCAlgorithm(alg string) bool {
	trimmed := strings.TrimSpace(alg)
	if trimmed == "" || strings.EqualFold(trimmed, "none") {
		return false
	}
	upper := strings.ToUpper(trimmed)
	return !strings.HasPrefix(upper, "HS")
}

func validateOIDCIssuers(issuers []OIDCIssuerConfig, nonDev bool, env string) error {
	seenIssuers := make(map[string]struct{}, len(issuers))
	for i, iss := range issuers {
		trimmedIss := strings.TrimSpace(iss.Issuer)
		if trimmedIss == "" {
			return fmt.Errorf("auth.oidc_issuers[%d].issuer is required", i)
		}
		if strings.TrimSpace(iss.Audience) == "" {
			return fmt.Errorf("auth.oidc_issuers[%d].audience is required", i)
		}
		if _, exists := seenIssuers[trimmedIss]; exists {
			return fmt.Errorf("duplicate auth.oidc_issuers[%d].issuer %q", i, trimmedIss)
		}
		seenIssuers[trimmedIss] = struct{}{}
		if strings.TrimSpace(iss.JWKSURL) == "" && strings.TrimSpace(iss.DiscoveryURL) == "" {
			u, err := url.Parse(trimmedIss)
			if err != nil || (u.Scheme != schemeHTTPS && u.Scheme != schemeHTTP) || u.Host == "" {
				return fmt.Errorf("auth.oidc_issuers[%d] requires jwks_url, discovery_url, or an http(s) issuer URL", i)
			}
		}
		for _, urlField := range []struct {
			name string
			val  string
		}{
			{"issuer", iss.Issuer},
			{"jwks_url", iss.JWKSURL},
			{"discovery_url", iss.DiscoveryURL},
		} {
			if err := requireHTTPSInNonDev(urlField.val, fmt.Sprintf("auth.oidc_issuers[%d].%s", i, urlField.name), nonDev, env); err != nil {
				return err
			}
		}
		for _, alg := range iss.Algorithms {
			if !isAllowedOIDCAlgorithm(alg) {
				return fmt.Errorf("auth.oidc_issuers[%d].algorithms contains unsupported or symmetric algorithm %q", i, alg)
			}
		}
		if err := validateGroupRoleMappings(fmt.Sprintf("auth.oidc_issuers[%d]", i), iss.GroupRoleMappings, iss.RoleMappingStrategy); err != nil {
			return err
		}
	}
	return nil
}

func validateGroupRoleMappings(prefix string, rules []GroupRoleMappingRule, strategy string) error {
	strategyNorm := strings.ToLower(strings.TrimSpace(strategy))
	if strategyNorm != "" && strategyNorm != "highest_privilege" && strategyNorm != "first_match" {
		return fmt.Errorf("%s.role_mapping_strategy must be \"highest_privilege\" or \"first_match\"", prefix)
	}
	for idx, r := range rules {
		if strings.TrimSpace(r.Group) == "" {
			return fmt.Errorf("%s.group_role_mappings[%d].group is required", prefix, idx)
		}
		switch strings.ToLower(strings.TrimSpace(r.Role)) {
		case "platform_admin", "org_admin", "org_viewer", "team_admin", "developer", "service_account", "viewer":
		default:
			return fmt.Errorf("%s.group_role_mappings[%d].role %q is not a valid GoRoute role", prefix, idx, r.Role)
		}
	}
	return nil
}

func validateSSOProviders(providers []SSOProviderConfig, publicBaseURL string, nonDev bool, env string) error {
	seenSSOProviders := make(map[string]struct{}, len(providers))
	for i, sso := range providers {
		id := strings.ToLower(strings.TrimSpace(sso.ID))
		if id == "" {
			id = strings.ToLower(strings.TrimSpace(sso.Name))
		}
		if id == "" {
			return fmt.Errorf("auth.sso_providers[%d]: id or name is required", i)
		}
		if _, dup := seenSSOProviders[id]; dup {
			return fmt.Errorf("duplicate auth.sso_providers[%d] id %q", i, id)
		}
		seenSSOProviders[id] = struct{}{}
		if err := validateSingleSSOProvider(i, id, sso, publicBaseURL, nonDev, env); err != nil {
			return err
		}
	}
	return nil
}

func validateSingleSSOProvider(i int, id string, sso SSOProviderConfig, publicBaseURL string, nonDev bool, env string) error {
	if strings.TrimSpace(sso.ClientID) == "" {
		return fmt.Errorf("auth.sso_providers[%d] (%q): client_id is required", i, id)
	}
	if isUnresolvedEnvReference(sso.ClientSecret) {
		return fmt.Errorf("auth.sso_providers[%d] (%q).client_secret contains an unresolved environment variable reference", i, id)
	}
	if err := validateSSOProviderURLs(i, id, sso, publicBaseURL, nonDev, env); err != nil {
		return err
	}
	ptype := strings.ToLower(strings.TrimSpace(sso.Type))
	if ptype == "" {
		ptype = "oidc"
	}
	if ptype != "oidc" {
		return fmt.Errorf("auth.sso_providers[%d] (%q): unsupported type %q (only standard \"oidc\" is supported)", i, id, sso.Type)
	}
	if !ssoProviderHasEndpointSource(sso) {
		return fmt.Errorf("auth.sso_providers[%d] (%q) requires discovery_url, an http(s) issuer, or authorization_endpoint + token_endpoint", i, id)
	}
	for _, alg := range sso.Algorithms {
		if !isAllowedOIDCAlgorithm(alg) {
			return fmt.Errorf("auth.sso_providers[%d] (%q).algorithms contains unsupported or symmetric algorithm %q", i, id, alg)
		}
	}
	return validateGroupRoleMappings(fmt.Sprintf("auth.sso_providers[%d] (%q)", i, id), sso.GroupRoleMappings, sso.RoleMappingStrategy)
}

func validateSSOProviderURLs(i int, id string, sso SSOProviderConfig, publicBaseURL string, nonDev bool, env string) error {
	for _, urlField := range []struct {
		name string
		val  string
	}{
		{"discovery_url", sso.DiscoveryURL},
		{"authorization_endpoint", sso.AuthorizationEndpoint},
		{"token_endpoint", sso.TokenEndpoint},
		{"jwks_url", sso.JWKSURL},
		{"redirect_url", sso.RedirectURL},
	} {
		raw := strings.TrimSpace(urlField.val)
		if raw == "" {
			continue
		}
		u, err := url.Parse(raw)
		if err != nil || (u.Scheme != schemeHTTP && u.Scheme != schemeHTTPS) || u.Host == "" {
			return fmt.Errorf("auth.sso_providers[%d] (%q).%s must be a valid http or https URL", i, id, urlField.name)
		}
		if err := requireHTTPSInNonDev(raw, fmt.Sprintf("auth.sso_providers[%d] (%q).%s", i, id, urlField.name), nonDev, env); err != nil {
			return err
		}
	}
	if !nonDev {
		return nil
	}
	if redirect := strings.TrimSpace(sso.RedirectURL); redirect != "" {
		if u, err := url.Parse(redirect); err != nil || u.Scheme != schemeHTTPS {
			return fmt.Errorf("security violation: auth.sso_providers[%d] (%q).redirect_url must use https in production", i, id)
		}
		return nil
	}
	u, err := url.Parse(strings.TrimSpace(publicBaseURL))
	if err != nil || u.Scheme != schemeHTTPS || u.Hostname() == "" {
		return fmt.Errorf("security violation: auth.sso_providers[%d] (%q) requires an https redirect_url or https server.public_base_url in production", i, id)
	}
	return nil
}

func ssoProviderHasEndpointSource(sso SSOProviderConfig) bool {
	if strings.TrimSpace(sso.DiscoveryURL) != "" {
		return true
	}
	if strings.TrimSpace(sso.AuthorizationEndpoint) != "" && strings.TrimSpace(sso.TokenEndpoint) != "" {
		return true
	}
	if iss := strings.TrimSpace(sso.Issuer); iss != "" {
		if u, err := url.Parse(iss); err == nil && (u.Scheme == schemeHTTP || u.Scheme == schemeHTTPS) && u.Host != "" {
			return true
		}
	}
	return false
}

func validateIntrospectionConfig(cfg IntrospectionConfig, nonDev bool, env string) error {
	for _, urlField := range []struct {
		name string
		val  string
	}{
		{"token_info_endpoint", cfg.TokenInfoEndpoint},
		{"issuer", cfg.Issuer},
		{"discovery_url", cfg.DiscoveryURL},
	} {
		raw := strings.TrimSpace(urlField.val)
		if raw == "" {
			continue
		}
		u, err := url.Parse(raw)
		if err != nil || (u.Scheme != schemeHTTP && u.Scheme != schemeHTTPS) || u.Host == "" {
			return fmt.Errorf("auth.introspection.%s must be a valid http or https URL", urlField.name)
		}
		if err := requireHTTPSInNonDev(raw, "auth.introspection."+urlField.name, nonDev, env); err != nil {
			return err
		}
	}
	switch strings.ToLower(strings.TrimSpace(cfg.Mode)) {
	case "", "auto", "introspect", "userinfo":
		return nil
	default:
		return fmt.Errorf("invalid auth.introspection.mode %q", cfg.Mode)
	}
}

func (c *Config) validateNetworkSecurity() error {
	c.Security.MCPScopedResourcePolicy = strings.ToLower(strings.TrimSpace(c.Security.MCPScopedResourcePolicy))
	switch c.Security.MCPScopedResourcePolicy {
	case "":
		c.Security.MCPScopedResourcePolicy = MCPScopedResourcePolicyDenyUnlessWildcard
	case MCPScopedResourcePolicyDenyUnlessWildcard, MCPScopedResourcePolicyAllowServerScoped:
	default:
		return fmt.Errorf("invalid security.mcp_scoped_resource_policy %q: must be %q or %q",
			c.Security.MCPScopedResourcePolicy, MCPScopedResourcePolicyDenyUnlessWildcard, MCPScopedResourcePolicyAllowServerScoped)
	}
	if err := c.validateOutboundSSRFPolicy(); err != nil {
		return err
	}
	for _, cidr := range c.Security.Network.InboundCaller.AllowedClientCIDRs {
		if _, _, err := net.ParseCIDR(strings.TrimSpace(cidr)); err != nil {
			return fmt.Errorf("invalid security.network.inbound_caller.allowed_client_cidrs %q: %w", cidr, err)
		}
	}
	for _, cidr := range c.Security.Network.InboundCaller.TrustedProxyCIDRs {
		if _, _, err := net.ParseCIDR(strings.TrimSpace(cidr)); err != nil {
			return fmt.Errorf("invalid security.network.inbound_caller.trusted_proxy_cidrs %q: %w", cidr, err)
		}
	}
	return nil
}

func (c *Config) validateOutboundSSRFPolicy() error {
	ssrf := c.Security.Network.OutboundSSRF
	if c.isNonDevEnvironment() {
		env := c.effectiveEnvironment()
		if ssrf.AllowLoopbackHTTP {
			return fmt.Errorf("security violation: security.network.outbound_ssrf.allow_loopback_http cannot be true in %q environment", env)
		}
		if len(ssrf.AllowedLoopbackTargets) > 0 {
			return fmt.Errorf("security violation: security.network.outbound_ssrf.allowed_loopback_targets cannot be set in %q environment", env)
		}
		if ssrf.AllowInsecureHTTP {
			return fmt.Errorf("security violation: security.network.outbound_ssrf.allow_insecure_http cannot be true in %q environment", env)
		}
		if ssrf.AllowPrivateNetworks {
			return fmt.Errorf("security violation: security.network.outbound_ssrf.allow_private_networks cannot be true in %q environment (use explicit allowed_private_cidrs instead)", env)
		}
	}
	for _, cidr := range ssrf.AllowedPrivateCIDRs {
		_, ipNet, err := net.ParseCIDR(strings.TrimSpace(cidr))
		if err != nil {
			return fmt.Errorf("invalid security.network.outbound_ssrf.allowed_private_cidrs %q: %w", cidr, err)
		}
		if c.isNonDevEnvironment() {
			if err := validateNonDevAllowedPrivateCIDR(cidr, ipNet, c.effectiveEnvironment()); err != nil {
				return err
			}
		}
	}
	for _, ipStr := range ssrf.BlockedIPs {
		if ip := net.ParseIP(strings.TrimSpace(ipStr)); ip == nil {
			return fmt.Errorf("invalid security.network.outbound_ssrf.blocked_ips %q: must be a valid IP address", ipStr)
		}
	}
	for _, rawPrefix := range ssrf.NAT64Prefixes {
		if _, err := netip.ParsePrefix(strings.TrimSpace(rawPrefix)); err != nil {
			return fmt.Errorf("invalid security.network.outbound_ssrf.nat64_prefixes %q: %w", rawPrefix, err)
		}
	}
	if _, err := ValidateEgressProxyURL(ssrf.EgressProxyURL); err != nil {
		return fmt.Errorf("invalid security.network.outbound_ssrf.egress_proxy_url: %w", err)
	}
	return nil
}

func validateNonDevAllowedPrivateCIDR(raw string, ipNet *net.IPNet, env string) error {
	ones, bits := ipNet.Mask.Size()
	if bits == 32 && ones < 8 {
		return fmt.Errorf("security violation: security.network.outbound_ssrf.allowed_private_cidrs %q is overly broad (IPv4 prefix must be at least /8 in %q environment)", raw, env)
	}
	if bits == 128 && ones < 7 {
		return fmt.Errorf("security violation: security.network.outbound_ssrf.allowed_private_cidrs %q is overly broad (IPv6 prefix must be at least /7 in %q environment)", raw, env)
	}
	if bits == 32 && ones >= 24 && ipNet.Contains(net.ParseIP("100.100.100.200")) {
		return fmt.Errorf("security violation: security.network.outbound_ssrf.allowed_private_cidrs %q overlaps forbidden cloud metadata IP in %q environment", raw, env)
	}
	forbiddenRanges := []string{
		"0.0.0.0/8",
		"127.0.0.0/8",
		"169.254.0.0/16",
		"224.0.0.0/4",
		"::/128",
		"::1/128",
		"fe80::/10",
		"ff00::/8",
		"fd00:ec2::254/128",
	}
	for _, fRaw := range forbiddenRanges {
		_, fNet, err := net.ParseCIDR(fRaw)
		if err != nil {
			continue
		}
		if (ipNet.IP.To4() != nil) != (fNet.IP.To4() != nil) {
			continue
		}
		if ipNet.Contains(fNet.IP) || fNet.Contains(ipNet.IP) {
			return fmt.Errorf("security violation: security.network.outbound_ssrf.allowed_private_cidrs %q overlaps forbidden loopback, link-local, multicast, or cloud metadata range (%s) in %q environment", raw, fRaw, env)
		}
	}
	return nil
}

func (c *Config) validateMCPAndA2A() error {
	if err := c.validateMCP(); err != nil {
		return err
	}
	return c.validateA2A()
}

func (c *Config) validateMCP() error {
	if !c.MCP.Enabled {
		return nil
	}
	if c.MCP.AllowStdioServers {
		// Fail-closed until verified OS-level sandboxing is implemented.
		return errors.New("mcp.allow_stdio_servers is not permitted in Release 1: OS-level sandboxing (BL-02) is required before enabling subprocess execution")
	}
	if c.MCP.MaxPayloadBytes <= 0 {
		c.MCP.MaxPayloadBytes = 10 * 1024 * 1024
	}
	if c.MCP.MaxBatchSize < 0 {
		return fmt.Errorf("invalid mcp.max_batch_size: %d", c.MCP.MaxBatchSize)
	}
	if c.MCP.MaxBatchSize == 0 {
		c.MCP.MaxBatchSize = 50
	}
	if c.MCP.DefaultTimeout <= 0 {
		c.MCP.DefaultTimeout = 30 * time.Second
	}
	return nil
}

func (c *Config) validateA2A() error {
	if !c.A2A.Enabled {
		return nil
	}
	if !c.A2A.EnableJSONRPC && !c.A2A.EnableHTTPJSON {
		return errors.New("a2a must enable at least one transport binding (enable_jsonrpc or enable_http_json)")
	}
	if err := c.validateA2ASigningAndJWKS(); err != nil {
		return err
	}
	return c.validateA2ADefaultsAndStreaming()
}

func (c *Config) validateA2ASigningAndJWKS() error {
	for _, alg := range c.A2A.AllowedSigningAlgs {
		upperAlg := strings.ToUpper(strings.TrimSpace(alg))
		if upperAlg == "NONE" || strings.HasPrefix(upperAlg, "HS") {
			return fmt.Errorf("unsafe a2a.allowed_signing_algs %q: symmetric/none algorithms are forbidden for AgentCard JWS verification", alg)
		}
	}
	for slug, rawJWKS := range c.A2A.TrustedCardJWKS {
		raw := strings.TrimSpace(rawJWKS)
		if raw == "" {
			return fmt.Errorf("a2a.trusted_card_jwks[%q] must not be empty", slug)
		}
		u, err := url.Parse(raw)
		if err != nil || (u.Scheme != schemeHTTP && u.Scheme != schemeHTTPS) || u.Hostname() == "" {
			return fmt.Errorf("a2a.trusted_card_jwks[%q] must be a valid http or https URL", slug)
		}
		if err := requireHTTPSInNonDev(raw, fmt.Sprintf("a2a.trusted_card_jwks[%q]", slug), c.isNonDevEnvironment(), c.effectiveEnvironment()); err != nil {
			return err
		}
	}
	return nil
}

func (c *Config) validateA2ADefaultsAndStreaming() error {
	if c.A2A.MaxTaskLifespan < 0 {
		return fmt.Errorf("invalid a2a.max_task_lifespan: %s", c.A2A.MaxTaskLifespan)
	}
	if c.A2A.MaxTaskLifespan == 0 {
		c.A2A.MaxTaskLifespan = 24 * time.Hour
	}
	if strings.TrimSpace(c.A2A.SigningKeyID) == "" {
		c.A2A.SigningKeyID = "gw-a2a-signer-v1"
	}
	if c.A2A.StreamBufferCapacity <= 0 {
		c.A2A.StreamBufferCapacity = 256
	}
	if c.A2A.StreamPublishInterval <= 0 {
		c.A2A.StreamPublishInterval = 50 * time.Millisecond
	}
	if c.A2A.StreamIdleTimeout < 0 {
		return fmt.Errorf("invalid a2a.stream_idle_timeout: %s", c.A2A.StreamIdleTimeout)
	}
	if c.A2A.StreamIdleTimeout == 0 {
		c.A2A.StreamIdleTimeout = 120 * time.Second
	}
	if c.A2A.StreamMaxDuration < 0 {
		return fmt.Errorf("invalid a2a.stream_max_duration: %s", c.A2A.StreamMaxDuration)
	}
	if c.A2A.StreamMaxDuration == 0 {
		c.A2A.StreamMaxDuration = 15 * time.Minute
	}
	gMode := strings.ToLower(strings.TrimSpace(c.A2A.StreamOutboundGuardrails))
	if gMode == "" {
		gMode = "incremental"
	}
	switch gMode {
	case "incremental", "buffered":
		c.A2A.StreamOutboundGuardrails = gMode
	default:
		return fmt.Errorf("invalid a2a.stream_outbound_guardrails %q: must be incremental or buffered", c.A2A.StreamOutboundGuardrails)
	}
	return nil
}

func (c *Config) validateGuardrails() error {
	for idx, def := range c.Guardrails.Definitions {
		name := strings.TrimSpace(def.Name)
		if name == "" {
			return fmt.Errorf("guardrails.definitions[%d]: name cannot be empty", idx)
		}
		if strings.TrimSpace(def.Provider) == "" {
			return fmt.Errorf("guardrails.definitions[%d] (%q): provider cannot be empty", idx, name)
		}
		if def.TimeoutMs < 0 {
			return fmt.Errorf("guardrails.definitions[%d] (%q): timeout_ms cannot be negative", idx, name)
		}
	}
	return nil
}

func validateAuthKeyRotation(authCfg AuthConfig) error {
	if endpoint, err := ValidateStrictHTTPSURL(ResolveEnvValue(authCfg.KeyRotationDeliveryURL), "key rotation delivery"); err != nil {
		return err
	} else if endpoint != "" && ResolveEnvValue(authCfg.KeyRotationDeliveryToken) == "" {
		return errors.New("auth.key_rotation_delivery_token is required when auth.key_rotation_delivery_url is configured")
	}

	sink := authCfg.KeyRotationSink
	driver := strings.ToLower(strings.TrimSpace(sink.Driver))
	if driver == "" {
		return nil
	}
	switch driver {
	case "webhook":
		addr := ResolveEnvValue(sink.Address)
		if strings.TrimSpace(addr) == "" {
			if strings.TrimSpace(ResolveEnvValue(authCfg.KeyRotationDeliveryURL)) != "" {
				return nil
			}
			return errors.New("auth.key_rotation_sink.address is required for webhook driver")
		}
		if _, err := ValidateStrictHTTPSURL(addr, "key rotation sink webhook"); err != nil {
			return err
		}
		token := ResolveEnvValue(sink.Token)
		if token == "" {
			token = ResolveEnvValue(authCfg.KeyRotationDeliveryToken)
		}
		if token == "" {
			return errors.New("auth.key_rotation_sink.token is required for webhook driver")
		}
	case "vault_kv2":
		addr, err := ValidateStrictHTTPSURL(ResolveEnvValue(sink.Address), "key rotation Vault KV v2 sink")
		if err != nil {
			return err
		}
		if addr == "" {
			return errors.New("auth.key_rotation_sink.address is required for vault_kv2 driver")
		}
		if ResolveEnvValue(sink.Token) == "" {
			return errors.New("auth.key_rotation_sink.token is required for vault_kv2 driver")
		}
	}
	return nil
}
