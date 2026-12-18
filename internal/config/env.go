package config

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

func envStr(key string, dst *string) {
	if v := os.Getenv(key); v != "" {
		*dst = v
	}
}

func envTrimStr(key string, dst *string) {
	if v := os.Getenv(key); v != "" {
		*dst = strings.TrimSpace(v)
	}
}

func (c *Config) recordEnvError(key, raw string, err error) {
	if c.envErr == nil {
		c.envErr = fmt.Errorf("invalid %s=%q: %w", key, raw, err)
	}
}

func (c *Config) envInt(key string, dst *int) {
	if v := os.Getenv(key); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			c.recordEnvError(key, v, err)
			return
		}
		*dst = n
	}
}

func (c *Config) envInt64(key string, dst *int64) {
	if v := os.Getenv(key); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			c.recordEnvError(key, v, err)
			return
		}
		*dst = n
	}
}

func (c *Config) envFloat(key string, dst *float64) {
	if v := os.Getenv(key); v != "" {
		f, err := strconv.ParseFloat(v, 64)
		if err != nil {
			c.recordEnvError(key, v, err)
			return
		}
		*dst = f
	}
}

func (c *Config) envBool(key string, dst *bool) {
	if v := os.Getenv(key); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			c.recordEnvError(key, v, err)
			return
		}
		*dst = b
	}
}

func (c *Config) envBoolPtr(key string, dst **bool) {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			c.recordEnvError(key, v, err)
			return
		}
		*dst = &b
	}
}

func (c *Config) envDuration(key string, dst *time.Duration) {
	if v := os.Getenv(key); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil {
			c.recordEnvError(key, v, err)
			return
		}
		*dst = d
	}
}

func splitTrimCSV(raw string) []string {
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func envNonEmptyCSV(key string, dst *[]string) {
	if v := os.Getenv(key); v != "" {
		if items := splitTrimCSV(v); len(items) > 0 {
			*dst = items
		}
	}
}

func (c *Config) resolveSecretEnvValues() {
	c.Storage.PostgresDSN = ResolveEnvValue(c.Storage.PostgresDSN)
	c.Storage.RedisPass = ResolveEnvValue(c.Storage.RedisPass)
	c.Cache.RedisPass = ResolveEnvValue(c.Cache.RedisPass)
	c.Auth.MasterAdminKey = ResolveEnvValue(c.Auth.MasterAdminKey)
	c.Auth.MasterEncryptionKey = ResolveEnvValue(c.Auth.MasterEncryptionKey)
	for i := range c.Auth.PreviousMasterEncryptionKeys {
		c.Auth.PreviousMasterEncryptionKeys[i] = ResolveEnvValue(c.Auth.PreviousMasterEncryptionKeys[i])
	}
	c.Auth.SessionSecret = ResolveEnvValue(c.Auth.SessionSecret)
	c.Auth.DefaultVirtualKey = ResolveEnvValue(c.Auth.DefaultVirtualKey)
	c.Auth.KeyRotationDeliveryURL = ResolveEnvValue(c.Auth.KeyRotationDeliveryURL)
	c.Auth.KeyRotationDeliveryToken = ResolveEnvValue(c.Auth.KeyRotationDeliveryToken)
	c.Auth.KeyRotationSink.Address = ResolveEnvValue(c.Auth.KeyRotationSink.Address)
	c.Auth.KeyRotationSink.Token = ResolveEnvValue(c.Auth.KeyRotationSink.Token)
	c.Auth.Introspection.ClientID = ResolveEnvValue(c.Auth.Introspection.ClientID)
	c.Auth.Introspection.ClientSecret = ResolveEnvValue(c.Auth.Introspection.ClientSecret)
	for i := range c.Auth.SSOProviders {
		c.Auth.SSOProviders[i].ClientID = ResolveEnvValue(c.Auth.SSOProviders[i].ClientID)
		c.Auth.SSOProviders[i].ClientSecret = ResolveEnvValue(c.Auth.SSOProviders[i].ClientSecret)
	}
	c.resolveOTelHeaderSecrets()
	c.Audit.SIEMWebhook.Secret = resolveEnvValuePreserveMissing(c.Audit.SIEMWebhook.Secret)
	c.Audit.SIEMWebhook.AuthHeader = resolveEnvValuePreserveMissing(c.Audit.SIEMWebhook.AuthHeader)
}

func resolveEnvValuePreserveMissing(raw string) string {
	v := strings.TrimSpace(raw)
	if v == "" {
		return ""
	}
	if isUnresolvedEnvReference(v) {
		resolved := ResolveEnvValue(v)
		if resolved == "" {
			return v
		}
		return resolved
	}
	return ResolveEnvValue(v)
}

func isUnresolvedEnvReference(raw string) bool {
	v := strings.TrimSpace(raw)
	if v == "" {
		return false
	}
	if strings.HasPrefix(v, "os.environ/") {
		return true
	}
	if strings.HasPrefix(v, "${") && strings.HasSuffix(v, "}") && len(v) > 3 {
		return true
	}
	return false
}

func (c *Config) applyServerAndStorageEnvOverrides() {
	c.applyServerEnvOverrides()
	c.applyStorageEnvOverrides()
}

func (c *Config) applyServerEnvOverrides() {
	c.envInt("GATEWAY_PORT", &c.Server.Port)
	c.envInt("GATEWAY_GRPC_PORT", &c.Server.GRPCPort)
	envTrimStr("GATEWAY_GRPC_TLS_CERT_FILE", &c.Server.GRPCTLSCertFile)
	envTrimStr("GATEWAY_GRPC_TLS_KEY_FILE", &c.Server.GRPCTLSKeyFile)
	c.envBool("GATEWAY_GRPC_ALLOW_INSECURE_DEV", &c.Server.GRPCAllowInsecureDev)
	envTrimStr("GATEWAY_PUBLIC_BASE_URL", &c.Server.PublicBaseURL)
	envNonEmptyCSV("GATEWAY_ALLOWED_HOSTS", &c.Server.AllowedHosts)
	envNonEmptyCSV("GATEWAY_CORS_ALLOWED_ORIGINS", &c.Server.CORSAllowedOrigins)
	c.envBool("GATEWAY_ENABLE_HSTS", &c.Server.EnableHSTS)
	envTrimStr("GATEWAY_SERVER_TRUSTED_REAL_IP_HEADER", &c.Server.TrustedRealIPHeader)
	envTrimStr("GATEWAY_SERVER_ADMIN_STRICT_JSON", &c.Server.AdminStrictJSON)
	c.envDuration("GATEWAY_SERVER_DRAIN_DELAY", &c.Server.DrainDelay)
	envTrimStr("GATEWAY_FILE_STORAGE_DIR", &c.Server.FileStorageDir)
	c.envInt64("GATEWAY_MAX_FILE_STORAGE_BYTES_PER_ORG", &c.Server.MaxFileStorageBytesPerOrg)
	c.envInt("GATEWAY_MAX_CONCURRENT_FILE_UPLOADS", &c.Server.MaxConcurrentFileUploads)
	c.envInt64("GATEWAY_MAX_RESPONSE_STREAM_BYTES", &c.Server.MaxResponseStreamBytes)
	c.envInt("GATEWAY_MAX_RESPONSE_TOOL_ITEMS", &c.Server.MaxResponseToolItems)
	c.envDuration("GATEWAY_REALTIME_MAX_SESSION_DURATION", &c.Realtime.MaxSessionDuration)
	c.envDuration("GATEWAY_REALTIME_IDLE_TIMEOUT", &c.Realtime.IdleTimeout)
	c.envDuration("GATEWAY_REALTIME_WRITE_TIMEOUT", &c.Realtime.WriteTimeout)
	c.envDuration("GATEWAY_REALTIME_PING_INTERVAL", &c.Realtime.PingInterval)
	c.envInt64("GATEWAY_ORCHESTRATOR_MAX_SPEND_MICROS", &c.Orchestrator.MaxSpendMicros)
	c.envBool("GATEWAY_BATCH_DURABLE_WORKERS", &c.Batch.DurableWorkers)
	c.envInt("GATEWAY_BATCH_WORKER_COUNT", &c.Batch.WorkerCount)
	c.envInt("GATEWAY_BATCH_MAX_CONCURRENT_PER_ORG", &c.Batch.MaxConcurrentPerOrg)
	c.envDuration("GATEWAY_BATCH_LEASE_DURATION", &c.Batch.LeaseDuration)
	c.envInt64("GATEWAY_BATCH_MAX_OUTPUT_BYTES", &c.Batch.MaxOutputBytes)
	c.envBool("GATEWAY_BATCH_ALLOW_LOCAL_STORAGE_MULTI_REPLICA", &c.Batch.AllowLocalStorageMultiReplica)

	envStr("GATEWAY_LOG_LEVEL", &c.Logging.Level)
	if v := os.Getenv("GATEWAY_LOG_FORMAT"); v != "" {
		c.Logging.Format = v
	} else if os.Getenv("ENV") == "production" || os.Getenv("GATEWAY_ENV") == "production" {
		c.Logging.Format = "json"
	}
	c.envBool("GATEWAY_LOG_ADD_SOURCE", &c.Logging.AddSource)
}

func (c *Config) applyStorageEnvOverrides() {
	if v := os.Getenv("GATEWAY_STORAGE_MODE"); v != "" {
		c.Storage.Mode = v
	} else if os.Getenv("GATEWAY_POSTGRES_DSN") != "" || os.Getenv("GATEWAY_STORAGE_POSTGRES_DSN") != "" {
		c.Storage.Mode = "postgres"
	}
	c.envBool("GATEWAY_STORAGE_ALLOW_UNSAFE_MEMORY_IN_PRODUCTION", &c.Storage.AllowUnsafeMemoryInProduction)
	c.envBool("GATEWAY_STORAGE_ALLOW_INSECURE_POSTGRES_TLS", &c.Storage.AllowInsecurePostgresTLS)
	envStr("GATEWAY_STORAGE_POSTGRES_DSN", &c.Storage.PostgresDSN)
	envStr("GATEWAY_POSTGRES_DSN", &c.Storage.PostgresDSN)
	envStr("GATEWAY_STORAGE_REDIS_ADDR", &c.Storage.RedisAddr)
	envStr("GATEWAY_REDIS_ADDR", &c.Storage.RedisAddr)
	if os.Getenv("GATEWAY_STORAGE_REDIS_ADDR") != "" || os.Getenv("GATEWAY_REDIS_ADDR") != "" || os.Getenv("GATEWAY_STORAGE_REDIS_ADDRS") != "" || os.Getenv("GATEWAY_REDIS_ADDRS") != "" {
		c.storageRedisExplicit = true
	}
	envNonEmptyCSV("GATEWAY_STORAGE_REDIS_ADDRS", &c.Storage.RedisAddrs)
	envNonEmptyCSV("GATEWAY_REDIS_ADDRS", &c.Storage.RedisAddrs)
	envStr("GATEWAY_STORAGE_REDIS_MASTER_NAME", &c.Storage.RedisMasterName)
	envStr("GATEWAY_REDIS_MASTER_NAME", &c.Storage.RedisMasterName)
	envStr("GATEWAY_STORAGE_REDIS_PASS", &c.Storage.RedisPass)
	envStr("GATEWAY_REDIS_PASS", &c.Storage.RedisPass)
	c.envBool("GATEWAY_STORAGE_REDIS_TLS_ENABLED", &c.Storage.RedisTLS.Enabled)
	envTrimStr("GATEWAY_STORAGE_REDIS_TLS_CA_FILE", &c.Storage.RedisTLS.CAFile)
	envTrimStr("GATEWAY_STORAGE_REDIS_TLS_CERT_FILE", &c.Storage.RedisTLS.CertFile)
	envTrimStr("GATEWAY_STORAGE_REDIS_TLS_KEY_FILE", &c.Storage.RedisTLS.KeyFile)
	envTrimStr("GATEWAY_STORAGE_REDIS_TLS_SERVER_NAME", &c.Storage.RedisTLS.ServerName)
	c.envBool("GATEWAY_STORAGE_ALLOW_INSECURE_REDIS_TLS", &c.Storage.AllowInsecureRedisTLS)
	c.envBoolPtr("GATEWAY_STORAGE_AUTO_MIGRATE", &c.Storage.AutoMigrate)
}

func (c *Config) applyObservabilityAndHealthEnvOverrides() {
	c.applyOTelEnvOverrides()

	// Audit retention and SIEM webhook env overrides.
	c.envInt("GATEWAY_AUDIT_RETENTION_DAYS", &c.Audit.RetentionDays)
	c.envBool("GATEWAY_AUDIT_SIEM_ENABLED", &c.Audit.SIEMWebhook.Enabled)
	envTrimStr("GATEWAY_AUDIT_SIEM_URL", &c.Audit.SIEMWebhook.URL)
	envStr("GATEWAY_AUDIT_SIEM_SECRET", &c.Audit.SIEMWebhook.Secret)
	envStr("GATEWAY_AUDIT_SIEM_AUTH_HEADER", &c.Audit.SIEMWebhook.AuthHeader)
	c.envInt("GATEWAY_AUDIT_SIEM_BATCH_SIZE", &c.Audit.SIEMWebhook.BatchSize)
	c.envDuration("GATEWAY_AUDIT_SIEM_FLUSH_INTERVAL", &c.Audit.SIEMWebhook.FlushInterval)
	c.envDuration("GATEWAY_AUDIT_SIEM_TIMEOUT", &c.Audit.SIEMWebhook.Timeout)
	c.envInt("GATEWAY_AUDIT_SIEM_MAX_QUEUE_SIZE", &c.Audit.SIEMWebhook.MaxQueueSize)

	// Active upstream health probe env overrides.
	c.envBoolPtr("GATEWAY_HEALTH_PROBE_ENABLED", &c.Health.ProbeEnabled)
	c.envDuration("GATEWAY_HEALTH_PROBE_INTERVAL", &c.Health.ProbeInterval)
	c.envDuration("GATEWAY_HEALTH_PROBE_TIMEOUT", &c.Health.ProbeTimeout)

	// Upstream provider streaming timeout env overrides.
	c.envDuration("GATEWAY_PROVIDERS_STREAM_FIRST_TOKEN_TIMEOUT", &c.Providers.StreamFirstTokenTimeout)
	c.envDuration("GATEWAY_PROVIDERS_STREAM_IDLE_TIMEOUT", &c.Providers.StreamIdleTimeout)
	c.envDuration("GATEWAY_PROVIDERS_STREAM_TOTAL_TIMEOUT", &c.Providers.StreamTotalTimeout)
	c.envBool("GATEWAY_PROVIDERS_REQUIRE_STREAM_DONE", &c.Providers.RequireStreamDone)
}

func (c *Config) applyAuthEnvOverrides() {
	envStr("GATEWAY_MASTER_ADMIN_KEY", &c.Auth.MasterAdminKey)
	envStr("GATEWAY_MASTER_ENCRYPTION_KEY", &c.Auth.MasterEncryptionKey)
	if v := os.Getenv("GATEWAY_PREVIOUS_MASTER_ENCRYPTION_KEYS"); v != "" {
		c.Auth.PreviousMasterEncryptionKeys = splitTrimCSV(v)
	}
	envTrimStr("GATEWAY_KEY_ROTATION_DELIVERY_URL", &c.Auth.KeyRotationDeliveryURL)
	envStr("GATEWAY_KEY_ROTATION_DELIVERY_TOKEN", &c.Auth.KeyRotationDeliveryToken)
	envTrimStr("GATEWAY_KEY_ROTATION_SINK_DRIVER", &c.Auth.KeyRotationSink.Driver)
	envTrimStr("GATEWAY_KEY_ROTATION_SINK_ADDRESS", &c.Auth.KeyRotationSink.Address)
	envTrimStr("GATEWAY_KEY_ROTATION_SINK_MOUNT", &c.Auth.KeyRotationSink.Mount)
	envTrimStr("GATEWAY_KEY_ROTATION_SINK_PATH_PREFIX", &c.Auth.KeyRotationSink.PathPrefix)
	envStr("GATEWAY_KEY_ROTATION_SINK_TOKEN", &c.Auth.KeyRotationSink.Token)
	envTrimStr("GATEWAY_KEY_ROTATION_SINK_NAMESPACE", &c.Auth.KeyRotationSink.Namespace)
	c.envBool("GATEWAY_ALLOW_MASTER_KEY_DATA_PLANE", &c.Auth.AllowMasterKeyDataPlane)
	c.envBool("GATEWAY_ENABLE_DATA_PLANE_JWT", &c.Auth.EnableDataPlaneJWT)
	envTrimStr("GATEWAY_CUSTOM_API_KEY_HEADER", &c.Auth.CustomAPIKeyHeader)
	envStr("GATEWAY_JWT_ISSUER", &c.Auth.JWTIssuer)
	envStr("GATEWAY_JWT_AUDIENCE", &c.Auth.JWTAudience)
	envStr("GATEWAY_OIDC_JWKS_URL", &c.Auth.OIDCJWKSURL)
	c.envDuration("GATEWAY_KEY_ROTATION_POLL_INTERVAL", &c.Auth.KeyRotationPollInterval)
	c.envDuration("GATEWAY_KEY_ROTATION_GRACE_PERIOD", &c.Auth.KeyRotationGracePeriod)
	envStr("GATEWAY_SESSION_SECRET", &c.Auth.SessionSecret)
	c.envDuration("GATEWAY_SESSION_TTL", &c.Auth.SessionTTL)
	envStr("GATEWAY_INTROSPECTION_CLIENT_ID", &c.Auth.Introspection.ClientID)
	envStr("GATEWAY_INTROSPECTION_CLIENT_SECRET", &c.Auth.Introspection.ClientSecret)
	c.envDuration("GATEWAY_CLI_LOGIN_DEFAULT_TTL", &c.Auth.CLILoginDefaultTTL)
	c.envDuration("GATEWAY_CLI_LOGIN_MAX_TTL", &c.Auth.CLILoginMaxTTL)
	c.envInt("GATEWAY_AUTH_START_RATE_LIMIT_PER_MIN", &c.Auth.AuthStartRateLimitPerMin)
	c.envBool("GATEWAY_AUTH_START_FAIL_CLOSED_ON_REDIS_ERROR", &c.Auth.AuthStartFailClosedOnRedisError)
	c.envInt("GATEWAY_AUTH_START_DEGRADED_LIMIT_PER_MIN", &c.Auth.AuthStartDegradedLimitPerMin)
	c.envInt("GATEWAY_AUTH_PRE_AUTH_INVALID_LIMIT_PER_MIN", &c.Auth.PreAuthInvalidLimitPerMin)
	c.envBoolPtr("GATEWAY_AUTH_JIT_REQUIRE_MEMBERSHIP", &c.Auth.JITRequireMembership)
	c.envBool("GATEWAY_AUTH_REQUIRE_CLIENT_APP_HEADER", &c.Auth.RequireClientAppHeader)
	c.envBool("GATEWAY_AUTH_ALLOW_VIEWER_CONTROL_PLANE_READ", &c.Auth.AllowViewerControlPlaneRead)
}

func (c *Config) applyRouterEnvOverrides() {
	c.envDuration("GATEWAY_ROUTER_DEFAULT_COOLDOWN", &c.Router.DefaultCooldown)
	c.envDuration("GATEWAY_ROUTER_BASE_RETRY_DELAY", &c.Router.BaseRetryDelay)
	c.envDuration("GATEWAY_ROUTER_MAX_RETRY_DELAY", &c.Router.MaxRetryDelay)
	c.envInt("GATEWAY_ROUTER_MAX_FALLBACK_DEPTH", &c.Router.MaxFallbackDepth)
	c.envBool("GATEWAY_ROUTER_ENABLE_MID_STREAM_CONTINUATION", &c.Router.EnableMidStreamContinuation)
	c.envInt("GATEWAY_ROUTER_MAX_STREAM_CONTINUATIONS", &c.Router.MaxStreamContinuations)
	c.envDuration("GATEWAY_ROUTER_HEALTH_STALENESS_THRESHOLD", &c.Router.HealthStalenessThreshold)
	c.envDuration("GATEWAY_ROUTER_ROUTING_SNAPSHOT_TTL", &c.Router.RoutingSnapshotTTL)
	c.envBool("GATEWAY_ROUTER_STRICT_CAPACITY_FILTERING", &c.Router.StrictCapacityFiltering)
	c.envDuration("GATEWAY_ROUTER_SESSION_AFFINITY_TTL", &c.Router.SessionAffinityTTL)
	c.envBool("GATEWAY_ROUTER_SESSION_AFFINITY_REPIN_ON_FAILOVER", &c.Router.SessionAffinityRepinOnFailover)
	c.envBool("GATEWAY_ROUTER_PROMPT_CACHE_AFFINITY", &c.Router.PromptCacheAffinity)
	envTrimStr("GATEWAY_ROUTER_PRE_ROUTER_MODE", &c.Router.PreRouterMode)
	c.envInt("GATEWAY_ROUTER_HEDGE_DELAY_MS", &c.Router.HedgeDelayMs)
	c.envInt("GATEWAY_ROUTER_MAX_HEDGE_CONCURRENCY", &c.Router.MaxHedgeConcurrency)
	c.envFloat("GATEWAY_ROUTER_LATENCY_TOLERANCE_PCT", &c.Router.LatencyTolerancePct)
	c.envDuration("GATEWAY_ROUTER_MAX_HONORED_RETRY_AFTER", &c.Router.MaxHonoredRetryAfter)
	c.envBool("GATEWAY_ROUTER_DISABLE_COOLDOWNS", &c.Router.DisableCooldowns)
	c.envBool("GATEWAY_ROUTER_FALLBACK_ON_SATURATION", &c.Router.FallbackOnSaturation)
	c.envBool("GATEWAY_ROUTER_DROP_UNSUPPORTED_PARAMS", &c.Router.DropUnsupportedParams)
	c.envBool("GATEWAY_ROUTER_FALLBACK_ON_UNSUPPORTED_PARAMS", &c.Router.FallbackOnUnsupportedParams)
	c.envBool("GATEWAY_ROUTER_ALLOW_STRATEGY_OVERRIDE", &c.Router.AllowStrategyOverride)
	c.envBool("GATEWAY_ROUTER_DEBUG_ROUTING_HEADERS", &c.Router.DebugRoutingHeaders)
	c.envInt("GATEWAY_ROUTER_MAX_MODEL_ALIASES", &c.Router.MaxModelAliases)
	c.envBool("GATEWAY_ROUTER_ALLOW_CLIENT_HEDGE_OVERRIDE", &c.Router.AllowClientHedgeOverride)
	c.envInt("GATEWAY_ROUTER_MIN_HEDGE_DELAY_MS", &c.Router.MinHedgeDelayMs)
}

func (c *Config) applyCacheEnvOverrides() {
	c.envBool("GATEWAY_CACHE_ENABLED", &c.Cache.Enabled)
	envTrimStr("GATEWAY_CACHE_TYPE", &c.Cache.Type)
	c.envDuration("GATEWAY_CACHE_DEFAULT_TTL", &c.Cache.DefaultTTL)
	envTrimStr("GATEWAY_CACHE_NAMESPACE", &c.Cache.Namespace)
	c.envInt("GATEWAY_CACHE_MAX_ENTRIES", &c.Cache.MaxEntries)
	c.envInt("GATEWAY_CACHE_MAX_ITEM_BYTES", &c.Cache.MaxItemBytes)
	c.envInt64("GATEWAY_CACHE_MAX_BYTES", &c.Cache.MaxBytes)
	if v, ok := os.LookupEnv("GATEWAY_CACHE_EXCLUDED_CALL_TYPES"); ok {
		c.Cache.ExcludedCallTypes = splitTrimCSV(v)
	}
	envTrimStr("GATEWAY_CACHE_REDIS_ADDR", &c.Cache.RedisAddr)
	envNonEmptyCSV("GATEWAY_CACHE_REDIS_ADDRS", &c.Cache.RedisAddrs)
	envTrimStr("GATEWAY_CACHE_REDIS_MASTER_NAME", &c.Cache.RedisMasterName)
	envStr("GATEWAY_CACHE_REDIS_PASS", &c.Cache.RedisPass)
	c.envInt("GATEWAY_CACHE_REDIS_DB", &c.Cache.RedisDB)
	c.envBool("GATEWAY_CACHE_REDIS_TLS", &c.Cache.RedisTLS)
	envTrimStr("GATEWAY_CACHE_REDIS_TLS_CA_FILE", &c.Cache.RedisTLSCAFile)
	envTrimStr("GATEWAY_CACHE_REDIS_TLS_CERT_FILE", &c.Cache.RedisTLSCertFile)
	envTrimStr("GATEWAY_CACHE_REDIS_TLS_KEY_FILE", &c.Cache.RedisTLSKeyFile)
	envTrimStr("GATEWAY_CACHE_REDIS_TLS_SERVER_NAME", &c.Cache.RedisTLSServerName)
	c.envBool("GATEWAY_CACHE_ALLOW_INSECURE_REDIS_TLS", &c.Cache.AllowInsecureRedisTLS)
	envTrimStr("GATEWAY_CACHE_SEMANTIC_EMBEDDING_MODEL", &c.Cache.Semantic.EmbeddingModel)
	c.envFloat("GATEWAY_CACHE_SEMANTIC_SIMILARITY_THRESHOLD", &c.Cache.Semantic.SimilarityThreshold)
	envTrimStr("GATEWAY_CACHE_SEMANTIC_INDEX_NAME", &c.Cache.Semantic.IndexName)
	envTrimStr("GATEWAY_CACHE_SEMANTIC_VECTOR_ALGORITHM", &c.Cache.Semantic.VectorAlgorithm)
	c.envDuration("GATEWAY_CACHE_SEMANTIC_EMBEDDING_TIMEOUT", &c.Cache.Semantic.EmbeddingTimeout)
	c.envInt("GATEWAY_CACHE_SEMANTIC_MAX_MESSAGES", &c.Cache.Semantic.MaxMessages)
	c.envInt("GATEWAY_CACHE_SEMANTIC_MAX_INPUT_CHARS", &c.Cache.Semantic.MaxInputChars)
}

func (c *Config) applyRateLimitEnvOverrides() {
	envTrimStr("GATEWAY_RATE_LIMIT_QUOTA_RECOVERY_MODE", &c.RateLimit.QuotaRecoveryMode)
	c.envBool("GATEWAY_RATELIMIT_FALLBACK_TO_LOCAL_ON_OUTAGE", &c.RateLimit.FallbackToLocalOnOutage)
	c.envBool("GATEWAY_RATE_LIMIT_FALLBACK_TO_LOCAL_ON_OUTAGE", &c.RateLimit.FallbackToLocalOnOutage)
}

func (c *Config) applyFinOpsAndProtocolEnvOverrides() {
	c.envDuration("GATEWAY_FINOPS_FLUSH_INTERVAL", &c.FinOps.FlushInterval)
	envTrimStr("GATEWAY_FINOPS_SOFT_BUDGET_WEBHOOK_URL", &c.FinOps.SoftBudgetWebhookURL)
	c.envInt("GATEWAY_FINOPS_SOFT_BUDGET_COOLDOWN_SEC", &c.FinOps.SoftBudgetCooldownSec)
	c.envFloat("GATEWAY_FINOPS_BUDGET_EXCEEDED_THROTTLE_PCT", &c.FinOps.BudgetExceededThrottlePct)
	envTrimStr("GATEWAY_FINOPS_ATTESTED_ZERO_COST_ADMISSION", &c.FinOps.AttestedZeroCostAdmission)
	c.envInt("GATEWAY_FINOPS_SPEND_LOG_RETENTION_DAYS", &c.FinOps.SpendLogRetentionDays)
	c.envInt("GATEWAY_FINOPS_MAX_SUMMARY_WINDOW_DAYS", &c.FinOps.MaxSummaryWindowDays)
	c.envBool("GATEWAY_SECURITY_SSRF_ALLOW_PRIVATE", &c.Security.Network.OutboundSSRF.AllowPrivateNetworks)
	envNonEmptyCSV("GATEWAY_SECURITY_SSRF_ALLOWED_PRIVATE_CIDRS", &c.Security.Network.OutboundSSRF.AllowedPrivateCIDRs)
	envNonEmptyCSV("GATEWAY_SECURITY_SSRF_NAT64_PREFIXES", &c.Security.Network.OutboundSSRF.NAT64Prefixes)
	c.envBool("GATEWAY_SECURITY_SSRF_ALLOW_INSECURE_HTTP", &c.Security.Network.OutboundSSRF.AllowInsecureHTTP)
	c.envBool("GATEWAY_ALLOW_LOOPBACK_HTTP", &c.Security.Network.OutboundSSRF.AllowLoopbackHTTP)
	c.envBool("GATEWAY_SECURITY_SSRF_ALLOW_LOOPBACK_HTTP", &c.Security.Network.OutboundSSRF.AllowLoopbackHTTP)
	envTrimStr("GATEWAY_SECURITY_MCP_SCOPED_RESOURCE_POLICY", &c.Security.MCPScopedResourcePolicy)
	c.envBoolPtr("GATEWAY_SECURITY_STRICT_SCIM_ROLES", &c.Security.StrictSCIMRoles)
	c.envBoolPtr("GATEWAY_SECURITY_VAULT_ALLOW_LEGACY_AAD_FALLBACK", &c.Security.Vault.AllowLegacyAADFallback)
	c.envBool("GATEWAY_MCP_ENABLED", &c.MCP.Enabled)
	c.envBool("GATEWAY_MCP_ALLOW_STDIO", &c.MCP.AllowStdioServers)
	c.envInt("GATEWAY_MCP_MAX_BATCH_SIZE", &c.MCP.MaxBatchSize)
	c.envBool("GATEWAY_A2A_ENABLED", &c.A2A.Enabled)
	envStr("GATEWAY_A2A_SIGNING_KEY_ID", &c.A2A.SigningKeyID)
	c.envDuration("GATEWAY_A2A_STREAM_IDLE_TIMEOUT", &c.A2A.StreamIdleTimeout)
	c.envDuration("GATEWAY_A2A_STREAM_MAX_DURATION", &c.A2A.StreamMaxDuration)
	envTrimStr("GATEWAY_A2A_STREAM_OUTBOUND_GUARDRAILS", &c.A2A.StreamOutboundGuardrails)
}
