package config

import (
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
)

// Default returns a production-ready default configuration.
func Default() *Config {
	return &Config{
		Providers:    defaultProvidersConfig(),
		Server:       defaultServerConfig(),
		Realtime:     defaultRealtimeConfig(),
		Orchestrator: OrchestratorConfig{MaxSpendMicros: 0},
		Logging:      LogConfig{Level: "info", Format: "text", AddSource: false},
		OTel:         defaultOTelConfig(),
		Health:       HealthConfig{ProbeInterval: 60 * time.Second, ProbeTimeout: 5 * time.Second},
		Storage:      defaultStorageConfig(),
		Auth:         defaultAuthConfig(),
		Router:       defaultRouterConfig(),
		RateLimit:    defaultRateLimitConfig(),
		Audit:        AuditConfig{RetentionDays: 365},
		FinOps:       defaultFinOpsConfig(),
		Batch:        defaultBatchConfig(),
		Discovery:    DiscoveryConfig{Enabled: true, SyncInterval: 6 * time.Hour, AutoApprove: false},
		Cache:        defaultCacheConfig(),
		Security:     defaultSecurityConfig(),
		MCP:          defaultMCPConfig(),
		A2A:          defaultA2AConfig(),
	}
}

func defaultProvidersConfig() ProvidersConfig {
	return ProvidersConfig{
		RequestTimeout:        2 * time.Minute,
		ResponseHeaderTimeout: 2 * time.Minute,
		StreamIdleTimeout:     2 * time.Minute,
		MaxIdleConns:          256,
		MaxIdleConnsPerHost:   64,
		MaxConnsPerHost:       256,
	}
}

func defaultServerConfig() ServerConfig {
	return ServerConfig{
		Host:                      "0.0.0.0",
		Port:                      8080,
		ReadTimeout:               30 * time.Second,
		WriteTimeout:              300 * time.Second, // High write timeout for long SSE reasoning streams
		IdleTimeout:               120 * time.Second,
		ShutdownTimeout:           15 * time.Second,
		MaxFileStorageBytesPerOrg: 5 * 1024 * 1024 * 1024, // 5 GiB per org
		MaxConcurrentFileUploads:  8,
		MaxResponseStreamBytes:    4 * 1024 * 1024,
		MaxResponseToolItems:      64,
	}
}

func defaultRealtimeConfig() RealtimeConfig {
	return RealtimeConfig{
		MaxSessionDuration: 30 * time.Minute,
		IdleTimeout:        5 * time.Minute,
		WriteTimeout:       10 * time.Second,
		PingInterval:       30 * time.Second,
	}
}

func defaultOTelConfig() OTelConfig {
	return OTelConfig{
		ServiceName: "ai-gateway-go",
		Timeout:     defaultOTLPTimeout,
		Metrics: OTelMetricsConfig{
			ExportInterval: 60 * time.Second,
		},
		Logs: OTelLogsConfig{
			MinLevel: defaultOTLPLogsLevel,
		},
	}
}

func defaultStorageConfig() StorageConfig {
	return StorageConfig{
		Mode:        "memory",
		PostgresDSN: "",
		RedisAddr:   "localhost:6379",
		RedisDB:     0,
	}
}

func defaultAuthConfig() AuthConfig {
	return AuthConfig{
		MasterAdminKey:          "",
		MasterEncryptionKey:     "",
		DefaultOrgID:            "org_default",
		L1CacheTTL:              15 * time.Second,
		L2CacheTTL:              5 * time.Minute,
		KeyRotationPollInterval: 1 * time.Minute,
		KeyRotationGracePeriod:  24 * time.Hour,
	}
}

func defaultRouterConfig() RouterConfig {
	return RouterConfig{
		DefaultFastAlias:               "fast",
		DefaultReasoningAlias:          "reasoning",
		DefaultCodingAlias:             "coding",
		ComplexityThreshold:            0.40,
		LongContextTokens:              32000,
		DefaultMaxRetries:              2,
		BaseRetryDelay:                 50 * time.Millisecond,
		MaxRetryDelay:                  2 * time.Second,
		DefaultCooldown:                60 * time.Second,
		FailureWindow:                  30 * time.Second,
		FailureThreshold:               3,
		MaxFallbackDepth:               16,
		MaxStreamContinuations:         1,
		SessionAffinityTTL:             30 * time.Minute,
		SessionAffinityRepinOnFailover: true,
		RoutingSnapshotTTL:             10 * time.Second,
		MaxHedgeConcurrency:            2,
		LatencyTolerancePct:            0.10,
		MaxHonoredRetryAfter:           60 * time.Second,
		MaxModelAliases:                8,
		MinHedgeDelayMs:                250,
		PriorityCapacity: PriorityCapacityConfig{
			SaturationThreshold:   0.80,
			ActiveCallerTTL:       60 * time.Second,
			WindowDuration:        60 * time.Second,
			DefaultWeight:         1.0,
			DefaultBorrowMultiple: 2.0,
		},
	}
}

func defaultRateLimitConfig() RateLimitConfig {
	return RateLimitConfig{
		Enabled:             true,
		WindowSeconds:       60,
		ConcurrencyTTLSec:   300,
		DefaultEstimatedTPM: 128,
		QuotaRecoveryMode:   "multi_stage",
		RedisTimeout:        50 * time.Millisecond,
	}
}

func defaultFinOpsConfig() FinOpsConfig {
	return FinOpsConfig{
		ChannelBufferSize:         16384,
		BatchSize:                 250,
		FlushInterval:             500 * time.Millisecond,
		WorkerCount:               2,
		SoftBudgetCooldownSec:     3600,
		BudgetExceededThrottlePct: 0.10,
		AttestedZeroCostAdmission: "allow",
		SpendLogRetentionDays:     90,
		MaxSummaryWindowDays:      90,
	}
}

func defaultBatchConfig() BatchConfig {
	return BatchConfig{
		DurableWorkers:      true,
		WorkerCount:         4,
		MaxConcurrentPerOrg: 2,
		LeaseDuration:       60 * time.Second,
		MaxOutputBytes:      128 << 20, // 128 MiB streamed to disk; never buffered in RAM.
	}
}

func defaultCacheConfig() CacheConfig {
	return CacheConfig{
		Enabled:           true,
		Type:              CacheTypeLocal,
		DefaultTTL:        1 * time.Hour,
		Namespace:         "gw:cache",
		MaxEntries:        4096,
		MaxItemBytes:      1 << 20,  // 1 MiB
		MaxBytes:          64 << 20, // 64 MiB
		ExcludedCallTypes: []string{"embedding"},
		Semantic: SemanticCacheConfig{
			SimilarityThreshold: 0.90,
			IndexName:           "gw_semantic_cache_idx",
			VectorAlgorithm:     VectorAlgorithmHNSW,
			EmbeddingTimeout:    2 * time.Second,
			MaxMessages:         4,
			MaxInputChars:       8000,
		},
	}
}

func defaultSecurityConfig() SecurityConfig {
	return SecurityConfig{
		MCPScopedResourcePolicy: MCPScopedResourcePolicyDenyUnlessWildcard,
		Network: NetworkSecurityConfig{
			OutboundSSRF: OutboundSSRFConfig{
				AllowPrivateNetworks: false,
				AllowedPrivateCIDRs:  nil,
				AllowInsecureHTTP:    false,
				AllowedSchemes:       []string{schemeHTTPS, schemeHTTP},
				BlockedIPs:           []string{"169.254.169.254"},
				DialTimeout:          10 * time.Second,
				MaxRedirects:         3,
			},
			InboundCaller: InboundCallerConfig{
				ExposeOnPublicInternet: false,
				AllowedClientCIDRs:     nil,
			},
		},
	}
}

func defaultMCPConfig() MCPConfig {
	return MCPConfig{
		Enabled:                   true,
		DefaultProtocolVersion:    domain.MCPProtocolVersion20260728,
		StrictSchemaValidation:    false,
		AllowStdioServers:         false,
		EnableSessionCompat2025:   true,
		SessionTTL2025:            15 * time.Minute,
		CacheKeySecret:            "",
		MaxPayloadBytes:           10 * 1024 * 1024,
		MaxBatchSize:              50,
		DefaultTimeout:            30 * time.Second,
		SubscriptionsListenActive: true,
	}
}

func defaultA2AConfig() A2AConfig {
	return A2AConfig{
		Enabled:                   true,
		EnableJSONRPC:             true,
		EnableHTTPJSON:            true,
		EnableSubscribePostCompat: false,
		AllowLegacyCardDiscovery:  false,
		MaxTaskLifespan:           24 * time.Hour,
		StreamBufferCapacity:      256,
		StreamPublishInterval:     50 * time.Millisecond,
		StreamIdleTimeout:         120 * time.Second,
		StreamMaxDuration:         15 * time.Minute,
		StreamOutboundGuardrails:  "incremental",
		MaxPushRetries:            5,
		SigningKeyID:              "gw-a2a-signer-v1",
		AllowedSigningAlgs:        []string{"ES256", "RS256", "EdDSA"},
		TrustedCardJWKS:           map[string]string{},
	}
}
