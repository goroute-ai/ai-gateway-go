package config

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/redaction"
	"github.com/jackc/pgx/v5/pgxpool"
	"gopkg.in/yaml.v3"
)

// Config holds the complete runtime configuration for the Enterprise AI Gateway.
type Config struct {
	Server       ServerConfig       `yaml:"server"`
	Logging      LogConfig          `yaml:"logging"`
	OTel         OTelConfig         `yaml:"otel"`
	Tracing      TracingConfig      `yaml:"tracing,omitempty"` // Deprecated YAML alias for otel
	Health       HealthConfig       `yaml:"health,omitempty"`
	Security     SecurityConfig     `yaml:"security"`
	Storage      StorageConfig      `yaml:"storage"`
	Auth         AuthConfig         `yaml:"auth"`
	Audit        AuditConfig        `yaml:"audit,omitempty"`
	Router       RouterConfig       `yaml:"router"`
	RateLimit    RateLimitConfig    `yaml:"rate_limit"`
	FinOps       FinOpsConfig       `yaml:"finops"`
	Batch        BatchConfig        `yaml:"batch,omitempty"`
	Discovery    DiscoveryConfig    `yaml:"discovery"`
	Cache        CacheConfig        `yaml:"cache"`
	Guardrails   GuardrailsConfig   `yaml:"guardrails"`
	MCP          MCPConfig          `yaml:"mcp"`
	A2A          A2AConfig          `yaml:"a2a"`
	Realtime     RealtimeConfig     `yaml:"realtime,omitempty"`
	Orchestrator OrchestratorConfig `yaml:"orchestrator,omitempty"`
	Providers    ProvidersConfig    `yaml:"providers"`
	ModelList    []ModelListEntry   `yaml:"model_list"`

	// Legacy top-level compatibility blocks retained for pkg/gateway/sdk.go and
	// older SDK configurations that predate storage.*. They are mapped into
	// Storage after YAML decoding with a deprecation warning.
	Database *LegacyDatabaseConfig `yaml:"database,omitempty"`
	Redis    *LegacyRedisConfig    `yaml:"redis,omitempty"`

	envErr error

	// storageRedisExplicit records that Redis was configured explicitly (YAML,
	// env, or legacy block) rather than inherited from Default(), so non-dev TLS
	// enforcement does not trip on the unused localhost default.
	storageRedisExplicit bool
}

// LegacyDatabaseConfig is the deprecated top-level database: YAML compatibility block.
type LegacyDatabaseConfig struct {
	URL string `yaml:"url"`
	DSN string `yaml:"dsn"`
}

// LegacyRedisConfig is the deprecated top-level redis: YAML compatibility block.
type LegacyRedisConfig struct {
	URL   string   `yaml:"url"`
	Addr  string   `yaml:"addr"`
	Addrs []string `yaml:"addrs"`
}

const (
	// MCPScopedResourcePolicyDenyUnlessWildcard denies scoped MCP resources/prompts/completions unless effective MCP tool policy is unrestricted or server-wildcard.
	MCPScopedResourcePolicyDenyUnlessWildcard = "deny_unless_wildcard"
	// MCPScopedResourcePolicyAllowServerScoped permits scoped MCP resources/prompts/completions for any caller authorized on the MCP server (one-release rollback mode).
	MCPScopedResourcePolicyAllowServerScoped = "allow_server_scoped"
)

// VaultSecurityConfig controls Vault AES-GCM additional authenticated data (AAD) migration behavior.
type VaultSecurityConfig struct {
	AllowLegacyAADFallback *bool `yaml:"allow_legacy_aad_fallback,omitempty"`
}

// AllowLegacyAADFallbackEnabled reports whether legacy nil-AAD decryption fallback is enabled.
// Defaults to false (strict AAD-only decryption); set true explicitly only during a rolling upgrade
// from pre-AAD ciphertexts until KEK rotation completes.
func (v VaultSecurityConfig) AllowLegacyAADFallbackEnabled() bool {
	if v.AllowLegacyAADFallback == nil {
		return false
	}
	return *v.AllowLegacyAADFallback
}

// SecurityConfig defines unified security, network egress/SSRF, and inbound controls.
type SecurityConfig struct {
	Network                 NetworkSecurityConfig `yaml:"network"`
	MCPScopedResourcePolicy string                `yaml:"mcp_scoped_resource_policy,omitempty"`
	StrictSCIMRoles         *bool                 `yaml:"strict_scim_roles,omitempty"`
	Vault                   VaultSecurityConfig   `yaml:"vault,omitempty"`
}

// IsStrictSCIMRoles reports whether SCIM virtual-key authentication enforces org_admin/platform_admin roles.
// Defaults to true when unset.
func (s SecurityConfig) IsStrictSCIMRoles() bool {
	if s.StrictSCIMRoles == nil {
		return true
	}
	return *s.StrictSCIMRoles
}

// NetworkSecurityConfig defines network perimeter policies for egress SSRF and ingress caller routing.
type NetworkSecurityConfig struct {
	OutboundSSRF  OutboundSSRFConfig  `yaml:"outbound_ssrf"`
	InboundCaller InboundCallerConfig `yaml:"inbound_caller"`
}

// OutboundSSRFConfig defines egress SSRF prevention policies.
type OutboundSSRFConfig struct {
	AllowPrivateNetworks   bool          `yaml:"allow_private_networks"`   // default false (or true in local test/dev)
	AllowedPrivateCIDRs    []string      `yaml:"allowed_private_cidrs"`    // e.g. ["10.0.0.0/8"]
	AllowInsecureHTTP      bool          `yaml:"allow_insecure_http"`      // default false (forces https:// upstream unless true)
	AllowLoopbackHTTP      bool          `yaml:"allow_loopback_http"`      // default false (permits http:// strictly to 127.0.0.0/8, ::1, localhost)
	AllowedLoopbackTargets []string      `yaml:"allowed_loopback_targets"` // optional exact loopback origins (e.g. ["http://127.0.0.1:11434"])
	AllowedSchemes         []string      `yaml:"allowed_schemes"`          // e.g. ["https", "http"]
	BlockedIPs             []string      `yaml:"blocked_ips"`              // e.g. ["169.254.169.254"]
	NAT64Prefixes          []string      `yaml:"nat64_prefixes"`           // operator NAT64 prefixes for embedded-IPv4 metadata checks
	DialTimeout            time.Duration `yaml:"dial_timeout"`
	MaxRedirects           int           `yaml:"max_redirects"`
	EgressProxyURL         string        `yaml:"egress_proxy_url" json:"egress_proxy_url"`
}

// InboundCallerConfig defines ingress network policies for incoming requests.
type InboundCallerConfig struct {
	ExposeOnPublicInternet bool     `yaml:"expose_on_public_internet"`
	AllowedClientCIDRs     []string `yaml:"allowed_client_cidrs"`
	TrustedProxyCIDRs      []string `yaml:"trusted_proxy_cidrs"`
}

// MCPConfig defines parameters for Model Context Protocol across all UI-selectable releases.
type MCPConfig struct {
	Enabled                   bool          `yaml:"enabled"`
	DefaultProtocolVersion    string        `yaml:"default_protocol_version"`         // default "2026-07-28"
	StrictSchemaValidation    bool          `yaml:"strict_schema_validation"`         // validate incoming JSON-RPC payloads against active schema.yaml
	AllowStdioServers         bool          `yaml:"allow_stdio_servers"`              // default false; stdio disabled unless explicitly enabled
	EnableSessionCompat2025   bool          `yaml:"enable_session_compat_2025"`       // enables stateful Streamable HTTP upstream sessions (2025-*)
	SessionTTL2025            time.Duration `yaml:"session_ttl_2025"`                 // session TTL for stateful Streamable HTTP (default 15m)
	CacheKeySecret            string        `yaml:"cache_key_secret"`                 // for HMAC-SHA256 cache keys (defaults to HKDF-SHA256 derived from Auth.MasterEncryptionKey)
	MaxPayloadBytes           int64         `yaml:"max_payload_bytes"`                // default 10MB
	MaxBatchSize              int           `yaml:"max_batch_size,omitempty"`         // default 50 JSON-RPC items per batch
	DefaultTimeout            time.Duration `yaml:"default_timeout"`                  // default 30s
	SubscriptionsListenActive bool          `yaml:"subscriptions_listen_active"`      // default true
	ToolExecutionDefault      string        `yaml:"tool_execution_default,omitempty"` // "server" (default) or "client"
}

// A2AConfig defines parameters for Agent-to-Agent Protocol (v1.0).
type A2AConfig struct {
	Enabled                   bool              `yaml:"enabled"`
	EnableJSONRPC             bool              `yaml:"enable_jsonrpc"`                       // default true
	EnableHTTPJSON            bool              `yaml:"enable_http_json"`                     // default true
	EnableSubscribePostCompat bool              `yaml:"enable_subscribe_post_compat"`         // default false (canonical is GET :subscribe)
	AllowLegacyCardDiscovery  bool              `yaml:"allow_legacy_card_discovery"`          // default false
	MaxTaskLifespan           time.Duration     `yaml:"max_task_lifespan"`                    // default 24h
	StreamBufferCapacity      int               `yaml:"stream_buffer_capacity"`               // default 256
	StreamPublishInterval     time.Duration     `yaml:"stream_publish_interval"`              // default 50ms
	StreamIdleTimeout         time.Duration     `yaml:"stream_idle_timeout,omitempty"`        // default 120s
	StreamMaxDuration         time.Duration     `yaml:"stream_max_duration,omitempty"`        // default 15m
	StreamOutboundGuardrails  string            `yaml:"stream_outbound_guardrails,omitempty"` // "incremental" (default) or "buffered"
	MaxPushRetries            int               `yaml:"max_push_retries"`                     // default 5
	SigningKeyID              string            `yaml:"signing_key_id"`                       // Gateway JWS signer kid
	AllowedSigningAlgs        []string          `yaml:"allowed_signing_algs"`                 // ["ES256", "RS256", "EdDSA"]
	TrustedCardJWKS           map[string]string `yaml:"trusted_card_jwks"`                    // upstream agent slug -> jwks URL
}

// LogConfig defines parameters for structured application and access logging.
type LogConfig struct {
	Level     string `yaml:"level"`      // "debug", "info", "warn", "error"
	Format    string `yaml:"format"`     // "text" (human readable) or "json" (cloud-native structured)
	AddSource bool   `yaml:"add_source"` // include file:line source location in log entries
}

// TracingConfig is a deprecated YAML alias for OTelConfig kept for backward compatibility.
type TracingConfig struct {
	Enabled      bool              `yaml:"enabled" json:"enabled"`
	OTLPEndpoint string            `yaml:"otlp_endpoint" json:"otlp_endpoint"`
	ServiceName  string            `yaml:"service_name" json:"service_name"`
	Headers      map[string]string `yaml:"headers,omitempty" json:"headers,omitempty"`
}

// OTelTracesConfig configures OpenTelemetry OTLP/HTTP trace export.
type OTelTracesConfig struct {
	Enabled        *bool             `yaml:"enabled,omitempty" json:"enabled"`
	Endpoint       string            `yaml:"endpoint,omitempty" json:"endpoint,omitempty"`
	Headers        map[string]string `yaml:"headers,omitempty" json:"headers,omitempty"`
	Timeout        time.Duration     `yaml:"timeout,omitempty" json:"timeout,omitempty"`
	Compression    string            `yaml:"compression,omitempty" json:"compression,omitempty"`
	Sampler        string            `yaml:"sampler,omitempty" json:"sampler,omitempty"`
	SamplerArg     float64           `yaml:"sampler_arg,omitempty" json:"sampler_arg,omitempty"`
	CaptureContent bool              `yaml:"capture_content,omitempty" json:"capture_content"`
}

// OTelMetricsConfig configures OpenTelemetry OTLP/HTTP periodic metric export.
type OTelMetricsConfig struct {
	Enabled        *bool             `yaml:"enabled,omitempty" json:"enabled"`
	Endpoint       string            `yaml:"endpoint,omitempty" json:"endpoint,omitempty"`
	Headers        map[string]string `yaml:"headers,omitempty" json:"headers,omitempty"`
	Timeout        time.Duration     `yaml:"timeout,omitempty" json:"timeout,omitempty"`
	Compression    string            `yaml:"compression,omitempty" json:"compression,omitempty"`
	ExportInterval time.Duration     `yaml:"export_interval,omitempty" json:"export_interval"`
}

// OTelLogsConfig configures OpenTelemetry OTLP/HTTP structured log export.
// Enabled defaults to true when otel.enabled is true (except via the legacy tracing: alias).
type OTelLogsConfig struct {
	Enabled     *bool             `yaml:"enabled,omitempty" json:"enabled"`
	Endpoint    string            `yaml:"endpoint,omitempty" json:"endpoint,omitempty"`
	Headers     map[string]string `yaml:"headers,omitempty" json:"headers,omitempty"`
	Timeout     time.Duration     `yaml:"timeout,omitempty" json:"timeout,omitempty"`
	Compression string            `yaml:"compression,omitempty" json:"compression,omitempty"`
	MinLevel    string            `yaml:"min_level,omitempty" json:"min_level,omitempty"`
	SampleRatio *float64          `yaml:"sample_ratio,omitempty" json:"sample_ratio,omitempty"`
}

// OTelConfig configures unified 3-signal OpenTelemetry (OTLP/HTTP) telemetry export
// for traces, metrics, and logs using OpenTelemetry GenAI semantic conventions.
type OTelConfig struct {
	Enabled               bool              `yaml:"enabled" json:"enabled"`
	Endpoint              string            `yaml:"endpoint,omitempty" json:"endpoint,omitempty"`
	Protocol              string            `yaml:"protocol,omitempty" json:"protocol,omitempty"`
	Timeout               time.Duration     `yaml:"timeout,omitempty" json:"timeout,omitempty"`
	Compression           string            `yaml:"compression,omitempty" json:"compression,omitempty"`
	ServiceName           string            `yaml:"service_name,omitempty" json:"service_name"`
	ServiceVersion        string            `yaml:"service_version,omitempty" json:"service_version,omitempty"`
	DeploymentEnvironment string            `yaml:"deployment_environment,omitempty" json:"deployment_environment,omitempty"`
	Headers               map[string]string `yaml:"headers,omitempty" json:"headers,omitempty"`
	Traces                OTelTracesConfig  `yaml:"traces,omitempty" json:"traces"`
	Metrics               OTelMetricsConfig `yaml:"metrics,omitempty" json:"metrics"`
	Logs                  OTelLogsConfig    `yaml:"logs,omitempty" json:"logs"`
}

// TracesEnabled reports whether OTLP trace export is enabled when OTel is enabled.
func (c OTelConfig) TracesEnabled() bool {
	if !c.Enabled {
		return false
	}
	if c.Traces.Enabled != nil {
		return *c.Traces.Enabled
	}
	return true
}

// MetricsEnabled reports whether OTLP metric export is enabled when OTel is enabled.
func (c OTelConfig) MetricsEnabled() bool {
	if !c.Enabled {
		return false
	}
	if c.Metrics.Enabled != nil {
		return *c.Metrics.Enabled
	}
	return true
}

// LogsEnabled reports whether OTLP log export is enabled when OTel is enabled.
// Defaults to true when otel.enabled is true unless explicitly disabled.
func (c OTelConfig) LogsEnabled() bool {
	if !c.Enabled {
		return false
	}
	if c.Logs.Enabled != nil {
		return *c.Logs.Enabled
	}
	return true
}

// ResolvedTracesEndpoint returns the effective OTLP/HTTP traces URL, or "" if none is configured.
func (c OTelConfig) ResolvedTracesEndpoint() string {
	return resolveOTLPSignalURL(c.Traces.Endpoint, c.Endpoint, "/v1/traces")
}

// ResolvedMetricsEndpoint returns the effective OTLP/HTTP metrics URL, or "" if none is configured.
func (c OTelConfig) ResolvedMetricsEndpoint() string {
	return resolveOTLPSignalURL(c.Metrics.Endpoint, c.Endpoint, "/v1/metrics")
}

// ResolvedLogsEndpoint returns the effective OTLP/HTTP logs URL, or "" if none is configured.
func (c OTelConfig) ResolvedLogsEndpoint() string {
	return resolveOTLPSignalURL(c.Logs.Endpoint, c.Endpoint, "/v1/logs")
}

func resolveOTLPSignalURL(signalOverride, baseEndpoint, defaultPath string) string {
	raw := strings.TrimSpace(signalOverride)
	fromBase := false
	if raw == "" {
		raw = strings.TrimSpace(baseEndpoint)
		fromBase = true
	}
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return raw
	}
	if fromBase {
		switch strings.TrimRight(u.Path, "/") {
		case "", "/v1/traces", "/v1/metrics", "/v1/logs":
			u.Path = defaultPath
		default:
			if !strings.HasSuffix(u.Path, defaultPath) {
				u.Path = strings.TrimRight(u.Path, "/") + defaultPath
			}
		}
	} else if u.Path == "" || u.Path == "/" {
		u.Path = defaultPath
	}
	return u.String()
}

// HealthConfig configures background active upstream deployment health probing.
type HealthConfig struct {
	ProbeEnabled  *bool         `yaml:"probe_enabled,omitempty" json:"probe_enabled"`
	ProbeInterval time.Duration `yaml:"probe_interval,omitempty" json:"probe_interval"`
	ProbeTimeout  time.Duration `yaml:"probe_timeout,omitempty" json:"probe_timeout"`
}

// IsProbeEnabled reports whether background upstream deployment health probing is enabled (default true).
func (h HealthConfig) IsProbeEnabled() bool {
	if h.ProbeEnabled != nil {
		return *h.ProbeEnabled
	}
	return true
}

// ModelListEntry defines a declarative model list entry in config.yaml,
// allowing developers to configure models, aliases ("fast", "reasoning"), and credentials
// without imperative Control Plane HTTP setup calls.
type ModelListEntry struct {
	ModelName              string                  `yaml:"model_name" json:"model_name"`
	ModelParams            ModelParams             `yaml:"model_params" json:"model_params"`
	RoutingStrategy        string                  `yaml:"routing_strategy,omitempty" json:"routing_strategy,omitempty"`
	Fallbacks              []string                `yaml:"fallbacks,omitempty" json:"fallbacks,omitempty"`
	ContextWindowFallbacks []domain.FallbackTarget `yaml:"context_window_fallbacks,omitempty" json:"context_window_fallbacks,omitempty"`
	ContentPolicyFallbacks []domain.FallbackTarget `yaml:"content_policy_fallbacks,omitempty" json:"content_policy_fallbacks,omitempty"`
	FallbackTargets        []domain.FallbackTarget `yaml:"fallback_targets,omitempty" json:"fallback_targets,omitempty"`
	SaturationFallbacks    []domain.FallbackTarget `yaml:"saturation_fallbacks,omitempty" json:"saturation_fallbacks,omitempty"`
	DropUnsupportedParams  bool                    `yaml:"drop_unsupported_params,omitempty" json:"drop_unsupported_params,omitempty"`
	DisableCooldowns       bool                    `yaml:"disable_cooldowns,omitempty" json:"disable_cooldowns,omitempty"`
}

// ModelParams holds upstream provider and model routing parameters for a deployment entry.
type ModelParams struct {
	Model               string            `yaml:"model" json:"model"`       // e.g. "openai/gpt-4o-mini" or "anthropic/claude-haiku-4-5-20251001"
	APIKey              string            `yaml:"api_key" json:"api_key"`   // literal key or "os.environ/OPENAI_API_KEY" or "${OPENAI_API_KEY}"
	APIBase             string            `yaml:"api_base" json:"api_base"` // optional custom upstream base URL
	Region              string            `yaml:"region,omitempty" json:"region,omitempty"`
	Weight              int               `yaml:"weight,omitempty" json:"weight,omitempty"`
	RPM                 int               `yaml:"rpm,omitempty" json:"rpm,omitempty"`
	TPM                 int               `yaml:"tpm,omitempty" json:"tpm,omitempty"`
	ITPM                int               `yaml:"itpm,omitempty" json:"itpm,omitempty"`
	OTPM                int               `yaml:"otpm,omitempty" json:"otpm,omitempty"`
	MaxParallelRequests int               `yaml:"max_parallel_requests,omitempty" json:"max_parallel_requests,omitempty"`
	Priority            int               `yaml:"priority,omitempty" json:"priority,omitempty"`
	Tags                []string          `yaml:"tags,omitempty" json:"tags,omitempty"`
	MaxBudgetMicros     int64             `yaml:"max_budget_micros,omitempty" json:"max_budget_micros,omitempty"`
	BudgetResetPeriod   string            `yaml:"budget_reset_period,omitempty" json:"budget_reset_period,omitempty"`
	Headers             map[string]string `yaml:"headers,omitempty" json:"headers,omitempty"`
}

// ProvidersConfig configures upstream HTTP client timeouts and connection pooling.
type ProvidersConfig struct {
	RequestTimeout          time.Duration `yaml:"request_timeout" json:"request_timeout"`
	ResponseHeaderTimeout   time.Duration `yaml:"response_header_timeout" json:"response_header_timeout"`
	StreamFirstTokenTimeout time.Duration `yaml:"stream_first_token_timeout" json:"stream_first_token_timeout"`
	StreamIdleTimeout       time.Duration `yaml:"stream_idle_timeout" json:"stream_idle_timeout"`
	StreamTotalTimeout      time.Duration `yaml:"stream_total_timeout" json:"stream_total_timeout"`
	RequireStreamDone       bool          `yaml:"require_stream_done" json:"require_stream_done"`
	MaxIdleConns            int           `yaml:"max_idle_conns" json:"max_idle_conns"`
	MaxIdleConnsPerHost     int           `yaml:"max_idle_conns_per_host" json:"max_idle_conns_per_host"`
	MaxConnsPerHost         int           `yaml:"max_conns_per_host" json:"max_conns_per_host"`
}

// GuardrailsConfig configures declarative external guardrail definitions seeded on startup.
type GuardrailsConfig struct {
	Definitions []GuardrailDefinitionConfig `yaml:"definitions,omitempty" json:"definitions,omitempty"`
}

// GuardrailDefinitionConfig defines a declarative external guardrail seeded into the registry on startup.
type GuardrailDefinitionConfig struct {
	ID         string         `yaml:"id,omitempty" json:"id,omitempty"`
	OrgID      string         `yaml:"org_id,omitempty" json:"org_id,omitempty"`
	Name       string         `yaml:"name" json:"name"`
	Provider   string         `yaml:"provider" json:"provider"`
	EventHooks []string       `yaml:"event_hooks,omitempty" json:"event_hooks,omitempty"`
	Enabled    *bool          `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	TimeoutMs  int            `yaml:"timeout_ms,omitempty" json:"timeout_ms,omitempty"`
	FailOpen   bool           `yaml:"fail_open,omitempty" json:"fail_open,omitempty"`
	Precedence int            `yaml:"precedence,omitempty" json:"precedence,omitempty"`
	Config     map[string]any `yaml:"config,omitempty" json:"config,omitempty"`
	Secrets    map[string]any `yaml:"secrets,omitempty" json:"secrets,omitempty"`
}

// ServerConfig configures HTTP/gRPC listeners, timeouts, CORS, HSTS, and per-organization file upload limits.
type ServerConfig struct {
	Environment               string        `yaml:"environment"`             // "development", "staging", or "production"
	PublicBaseURL             string        `yaml:"public_base_url"`         // Canonical external origin (e.g. "https://gateway.example.com") for SSO, CLI, and signed A2A agent cards
	AllowedHosts              []string      `yaml:"allowed_hosts,omitempty"` // Optional explicit Host allowlist (host[:port]) when public_base_url is unset
	Host                      string        `yaml:"host"`
	Port                      int           `yaml:"port"`
	GRPCPort                  int           `yaml:"grpc_port"`               // 0 = disabled; >0 enables A2A gRPC server
	GRPCTLSCertFile           string        `yaml:"grpc_tls_cert_file"`      // Required when grpc_port > 0 outside development/test
	GRPCTLSKeyFile            string        `yaml:"grpc_tls_key_file"`       // Required when grpc_port > 0 outside development/test
	GRPCAllowInsecureDev      bool          `yaml:"grpc_allow_insecure_dev"` // Explicit opt-in for plaintext gRPC in development only
	ReadTimeout               time.Duration `yaml:"read_timeout"`
	WriteTimeout              time.Duration `yaml:"write_timeout"`
	IdleTimeout               time.Duration `yaml:"idle_timeout"`
	ShutdownTimeout           time.Duration `yaml:"shutdown_timeout"`
	DrainDelay                time.Duration `yaml:"drain_delay"` // Pre-shutdown /readyz=503 grace window for LB deregistration (default 0s)
	CORSAllowedOrigins        []string      `yaml:"cors_allowed_origins"`
	CORSAllowCredentials      bool          `yaml:"cors_allow_credentials"`
	EnableHSTS                bool          `yaml:"enable_hsts"`
	TrustedRealIPHeader       string        `yaml:"trusted_real_ip_header,omitempty"` // Optional single real-IP header trusted from trusted_proxy_cidrs (empty ignores True-Client-IP/X-Real-IP)
	FileStorageDir            string        `yaml:"file_storage_dir,omitempty"`       // Directory for /v1/files & /v1/batches (mount shared RWX volume in HA)
	MaxFileStorageBytesPerOrg int64         `yaml:"max_file_storage_bytes_per_org"`   // 0 = unlimited
	MaxConcurrentFileUploads  int           `yaml:"max_concurrent_file_uploads"`      // 0 = unlimited
	AdminStrictJSON           string        `yaml:"admin_strict_json,omitempty"`      // "off", "warn" (default), "enforce"
	MaxResponseStreamBytes    int64         `yaml:"max_response_stream_bytes"`        // cumulative /v1/responses stream accumulation cap (default 4 MiB)
	MaxResponseToolItems      int           `yaml:"max_response_tool_items"`          // max distinct tool-call items on /v1/responses streams (default 64)
}

// RealtimeConfig bounds WebSocket realtime session lifetime, idle reads, and per-frame writes.
type RealtimeConfig struct {
	MaxSessionDuration time.Duration `yaml:"max_session_duration" json:"max_session_duration"`
	IdleTimeout        time.Duration `yaml:"idle_timeout" json:"idle_timeout"`
	WriteTimeout       time.Duration `yaml:"write_timeout" json:"write_timeout"`
	PingInterval       time.Duration `yaml:"ping_interval" json:"ping_interval"`
}

// OrchestratorConfig bounds the server-side multi-turn MCP tool orchestration loop.
type OrchestratorConfig struct {
	MaxSpendMicros int64 `yaml:"max_spend_micros" json:"max_spend_micros"` // 0 = unlimited
}

// RDSIAMConfig configures AWS RDS IAM database authentication (ambient cloud IAM remains opt-in).
type RDSIAMConfig struct {
	Enabled         bool   `yaml:"enabled"`
	Region          string `yaml:"region"`
	AccessKeyID     string `yaml:"access_key_id,omitempty"`
	SecretAccessKey string `yaml:"secret_access_key,omitempty"`
	SessionToken    string `yaml:"session_token,omitempty"`
	RoleARN         string `yaml:"role_arn,omitempty"`
	WebIdentityFile string `yaml:"web_identity_token_file,omitempty"`
}

// StorageConfig configures the primary metadata repository (memory or postgres) and Redis state fabric.
type StorageConfig struct {
	Mode                          string         `yaml:"mode"` // "memory" or "postgres"
	AllowUnsafeMemoryInProduction bool           `yaml:"allow_unsafe_memory_in_production"`
	AllowInsecurePostgresTLS      bool           `yaml:"allow_insecure_postgres_tls"`
	PostgresDSN                   string         `yaml:"postgres_dsn"`
	RDSIAM                        RDSIAMConfig   `yaml:"rds_iam,omitempty"`
	RedisAddr                     string         `yaml:"redis_addr"`
	RedisAddrs                    []string       `yaml:"redis_addrs"`
	RedisMasterName               string         `yaml:"redis_master_name"`
	RedisPass                     string         `yaml:"redis_pass"`
	RedisDB                       int            `yaml:"redis_db"`
	RedisTLS                      RedisTLSConfig `yaml:"redis_tls,omitempty"`
	AllowInsecureRedisTLS         bool           `yaml:"allow_insecure_redis_tls"`
	AutoMigrate                   *bool          `yaml:"auto_migrate,omitempty"`
}

// RedisTLSConfig configures verified TLS (optionally mutual TLS) for the Redis state fabric.
type RedisTLSConfig struct {
	Enabled    bool   `yaml:"enabled"`
	CAFile     string `yaml:"ca_file,omitempty"`
	CertFile   string `yaml:"cert_file,omitempty"`
	KeyFile    string `yaml:"key_file,omitempty"`
	ServerName string `yaml:"server_name,omitempty"`
}

// AutoMigrateEnabled reports whether startup schema migrations should run.
// It defaults to true in development/test and false in every other environment.
func (c *Config) AutoMigrateEnabled() bool {
	if c == nil {
		return false
	}
	if c.Storage.AutoMigrate != nil {
		return *c.Storage.AutoMigrate
	}
	return !c.isNonDevEnvironment()
}

// RedisConfigured reports whether the Redis state fabric was explicitly
// configured (YAML, env, legacy block, custom address, or TLS options). The
// built-in localhost default alone does not count, so production never silently
// connects to a plaintext local Redis.
func (c *Config) RedisConfigured() bool {
	if c == nil {
		return false
	}
	if c.storageRedisExplicit || c.Storage.RedisTLS.Enabled || len(c.Storage.RedisAddrs) > 0 {
		return true
	}
	addr := strings.TrimSpace(c.Storage.RedisAddr)
	return addr != "" && addr != Default().Storage.RedisAddr
}

// OIDCClaimMapping maps custom JWT claim paths to GoRoute identity fields.
type OIDCClaimMapping struct {
	UserID  string `yaml:"user_id,omitempty"`
	Email   string `yaml:"email,omitempty"`
	OrgID   string `yaml:"org_id,omitempty"`
	TeamIDs string `yaml:"team_ids,omitempty"`
	Role    string `yaml:"role,omitempty"`
	Groups  string `yaml:"groups,omitempty"`
	EndUser string `yaml:"end_user,omitempty"`
}

// GroupRoleMappingRule maps an IdP group or realm-role value to a GoRoute role.
type GroupRoleMappingRule struct {
	Group string `yaml:"group" json:"group"`
	Role  string `yaml:"role" json:"role"`
}

// OIDCIssuerConfig configures a single OIDC/JWT issuer for multi-issuer verification.
type OIDCIssuerConfig struct {
	Issuer                    string                 `yaml:"issuer"`
	Audience                  string                 `yaml:"audience,omitempty"`
	JWKSURL                   string                 `yaml:"jwks_url,omitempty"`
	DiscoveryURL              string                 `yaml:"discovery_url,omitempty"`
	Algorithms                []string               `yaml:"algorithms,omitempty"`
	AllowedEmailDomains       []string               `yaml:"allowed_email_domains,omitempty"`
	AllowUnverifiedEmail      bool                   `yaml:"allow_unverified_email,omitempty"`
	AllowPrivilegedRoleClaims bool                   `yaml:"allow_privileged_role_claims,omitempty"`
	ClaimMapping              OIDCClaimMapping       `yaml:"claim_mapping,omitempty"`
	GroupRoleMappings         []GroupRoleMappingRule `yaml:"group_role_mappings,omitempty"`
	RoleMappingStrategy       string                 `yaml:"role_mapping_strategy,omitempty"`
	GroupTeamMappings         map[string]string      `yaml:"group_team_mappings,omitempty"`
	AutoRegister              bool                   `yaml:"auto_register,omitempty"`
	DefaultOrgID              string                 `yaml:"default_org_id,omitempty"`
	AllowedOrgIDs             []string               `yaml:"allowed_org_ids,omitempty"`
	AllowOrgClaim             bool                   `yaml:"allow_org_claim,omitempty"`
	DefaultTeamID             string                 `yaml:"default_team_id,omitempty"`
	DefaultRole               string                 `yaml:"default_role,omitempty"`
}

// IntrospectionConfig configures OAuth 2.0 RFC 7662 token introspection or OIDC UserInfo verification.
type IntrospectionConfig struct {
	TokenInfoEndpoint         string        `yaml:"token_info_endpoint,omitempty"`
	Issuer                    string        `yaml:"issuer,omitempty"`
	Audience                  string        `yaml:"audience,omitempty"`
	DiscoveryURL              string        `yaml:"discovery_url,omitempty"`
	ClientID                  string        `yaml:"client_id,omitempty"`
	ClientSecret              string        `yaml:"client_secret,omitempty"`
	Mode                      string        `yaml:"mode,omitempty"`
	UserIDField               string        `yaml:"user_id_field,omitempty"`
	EmailField                string        `yaml:"email_field,omitempty"`
	RoleField                 string        `yaml:"role_field,omitempty"`
	OrgIDField                string        `yaml:"org_id_field,omitempty"`
	TeamIDField               string        `yaml:"team_id_field,omitempty"`
	CacheTTL                  time.Duration `yaml:"cache_ttl,omitempty"`
	AutoRegister              bool          `yaml:"auto_register,omitempty"`
	AllowUnverifiedEmail      bool          `yaml:"allow_unverified_email,omitempty"`
	AllowPrivilegedRoleClaims bool          `yaml:"allow_privileged_role_claims,omitempty"`
	DefaultOrgID              string        `yaml:"default_org_id,omitempty"`
	AllowedOrgIDs             []string      `yaml:"allowed_org_ids,omitempty"`
	AllowOrgClaim             bool          `yaml:"allow_org_claim,omitempty"`
	DefaultTeamID             string        `yaml:"default_team_id,omitempty"`
	DefaultRole               string        `yaml:"default_role,omitempty"`
}

// SSOProviderConfig configures an interactive OIDC SSO identity provider for Control Plane and CLI login.
type SSOProviderConfig struct {
	ID                        string                 `yaml:"id,omitempty"`
	Name                      string                 `yaml:"name,omitempty"`
	Type                      string                 `yaml:"type,omitempty"`
	DisplayName               string                 `yaml:"display_name,omitempty"`
	ClientID                  string                 `yaml:"client_id"`
	ClientSecret              string                 `yaml:"client_secret,omitempty"`
	Issuer                    string                 `yaml:"issuer,omitempty"`
	AuthorizationEndpoint     string                 `yaml:"authorization_endpoint,omitempty"`
	TokenEndpoint             string                 `yaml:"token_endpoint,omitempty"`
	JWKSURL                   string                 `yaml:"jwks_url,omitempty"`
	DiscoveryURL              string                 `yaml:"discovery_url,omitempty"`
	Scopes                    []string               `yaml:"scopes,omitempty"`
	RedirectURL               string                 `yaml:"redirect_url,omitempty"`
	AllowedEmailDomains       []string               `yaml:"allowed_email_domains,omitempty"`
	AllowUnverifiedEmail      bool                   `yaml:"allow_unverified_email,omitempty"`
	AllowPrivilegedRoleClaims bool                   `yaml:"allow_privileged_role_claims,omitempty"`
	AutoRegister              bool                   `yaml:"auto_register,omitempty"`
	DefaultOrgID              string                 `yaml:"default_org_id,omitempty"`
	AllowedOrgIDs             []string               `yaml:"allowed_org_ids,omitempty"`
	AllowOrgClaim             bool                   `yaml:"allow_org_claim,omitempty"`
	DefaultTeamID             string                 `yaml:"default_team_id,omitempty"`
	DefaultRole               string                 `yaml:"default_role,omitempty"`
	Algorithms                []string               `yaml:"algorithms,omitempty"`
	ClaimMapping              OIDCClaimMapping       `yaml:"claim_mapping,omitempty"`
	GroupRoleMappings         []GroupRoleMappingRule `yaml:"group_role_mappings,omitempty"`
	RoleMappingStrategy       string                 `yaml:"role_mapping_strategy,omitempty"`
	GroupTeamMappings         map[string]string      `yaml:"group_team_mappings,omitempty"`
	SyncRolesOnLogin          bool                   `yaml:"sync_roles_on_login,omitempty"`
}

// ExternalAuthorizerConfig configures an optional standalone HTTP Webhook or OPA REST API policy authorizer.
type ExternalAuthorizerConfig struct {
	Enabled    bool          `yaml:"enabled,omitempty"`
	Mode       string        `yaml:"mode,omitempty"`        // "webhook" (default) or "opa"
	URL        string        `yaml:"url,omitempty"`         // HTTPS endpoint (SSRF-validated via network.Policy)
	Timeout    time.Duration `yaml:"timeout,omitempty"`     // Default 500ms, max 5s
	FailMode   string        `yaml:"fail_mode,omitempty"`   // "closed" (default) or "open"
	CacheTTL   time.Duration `yaml:"cache_ttl,omitempty"`   // Optional short-lived L1 decision cache TTL
	AuthHeader string        `yaml:"auth_header,omitempty"` // Optional Authorization header (supports os.environ/...)
	HMACSecret string        `yaml:"hmac_secret,omitempty"` // Optional secret for X-GoRoute-Signature-256 (supports os.environ/...)
}

// AuditConfig configures administrative audit logging, retention, and optional SIEM export.
type AuditConfig struct {
	RetentionDays int                    `yaml:"retention_days,omitempty"` // 0 disables pruning
	SIEMWebhook   AuditSIEMWebhookConfig `yaml:"siem_webhook,omitempty"`
}

// AuditSIEMWebhookConfig configures async batched SIEM webhook delivery for audit records.
type AuditSIEMWebhookConfig struct {
	Enabled       bool          `yaml:"enabled,omitempty"`
	URL           string        `yaml:"url,omitempty"`
	Secret        string        `yaml:"secret,omitempty"`      // Optional HMAC-SHA256 signing secret
	AuthHeader    string        `yaml:"auth_header,omitempty"` // Optional Authorization header
	BatchSize     int           `yaml:"batch_size,omitempty"`
	FlushInterval time.Duration `yaml:"flush_interval,omitempty"`
	Timeout       time.Duration `yaml:"timeout,omitempty"`
	MaxQueueSize  int           `yaml:"max_queue_size,omitempty"`
}

// KeyRotationSinkConfig configures declarative external secret-manager synchronization
// for automated virtual key rotations.
type KeyRotationSinkConfig struct {
	Driver     string `yaml:"driver,omitempty"`      // "", "webhook", "vault_kv2"
	Address    string `yaml:"address,omitempty"`     // HTTPS endpoint for Webhook or Vault KV v2
	Mount      string `yaml:"mount,omitempty"`       // Vault KV v2 mount name (default "secret")
	PathPrefix string `yaml:"path_prefix,omitempty"` // Secret path prefix (default "goroute/virtual-keys")
	Token      string `yaml:"token,omitempty"`       // Vault/Webhook token (supports os.environ/...)
	Namespace  string `yaml:"namespace,omitempty"`   // Optional Vault namespace header
}

// AuthConfig configures virtual-key, OIDC/JWKS, SSO, introspection, and key rotation.
type AuthConfig struct {
	AllowAmbientCloudIAM            bool                     `yaml:"allow_ambient_cloud_iam,omitempty"`
	MasterAdminKey                  string                   `yaml:"master_admin_key"`
	MasterEncryptionKey             string                   `yaml:"master_encryption_key"` // 32-byte hex or raw string for AES-256-GCM KEK
	PreviousMasterEncryptionKeys    []string                 `yaml:"previous_master_encryption_keys,omitempty"`
	AllowMasterKeyDataPlane         bool                     `yaml:"allow_master_key_data_plane"`
	EnableDataPlaneJWT              bool                     `yaml:"enable_data_plane_jwt"`
	CustomAPIKeyHeader              string                   `yaml:"custom_api_key_header"`
	RequireClientAppHeader          bool                     `yaml:"require_client_app_header,omitempty"`
	AllowViewerControlPlaneRead     bool                     `yaml:"allow_viewer_control_plane_read,omitempty"`
	JWTIssuer                       string                   `yaml:"jwt_issuer"`
	JWTAudience                     string                   `yaml:"jwt_audience"`
	OIDCJWKSURL                     string                   `yaml:"oidc_jwks_url"`
	OIDCIssuers                     []OIDCIssuerConfig       `yaml:"oidc_issuers,omitempty"`
	SSOProviders                    []SSOProviderConfig      `yaml:"sso_providers,omitempty"`
	Introspection                   IntrospectionConfig      `yaml:"introspection,omitempty"`
	DefaultOrgID                    string                   `yaml:"default_org_id"`
	DefaultVirtualKey               string                   `yaml:"default_virtual_key"`
	L1CacheTTL                      time.Duration            `yaml:"l1_cache_ttl"`
	L2CacheTTL                      time.Duration            `yaml:"l2_cache_ttl"`
	KeyRotationDeliveryURL          string                   `yaml:"key_rotation_delivery_url,omitempty"`
	KeyRotationDeliveryToken        string                   `yaml:"key_rotation_delivery_token,omitempty"`
	KeyRotationSink                 KeyRotationSinkConfig    `yaml:"key_rotation_sink,omitempty"`
	KeyRotationPollInterval         time.Duration            `yaml:"key_rotation_poll_interval,omitempty"`
	KeyRotationGracePeriod          time.Duration            `yaml:"key_rotation_grace_period,omitempty"`
	KeyExpiryAlertPollInterval      time.Duration            `yaml:"key_expiry_alert_poll_interval,omitempty"`
	SessionSecret                   string                   `yaml:"session_secret,omitempty"`
	SessionTTL                      time.Duration            `yaml:"session_ttl,omitempty"`
	CLILoginDefaultTTL              time.Duration            `yaml:"cli_login_default_ttl,omitempty"`
	CLILoginMaxTTL                  time.Duration            `yaml:"cli_login_max_ttl,omitempty"`
	AuthStartRateLimitPerMin        int                      `yaml:"auth_start_rate_limit_per_min,omitempty"`
	AuthStartFailClosedOnRedisError bool                     `yaml:"auth_start_fail_closed_on_redis_error,omitempty"`
	AuthStartDegradedLimitPerMin    int                      `yaml:"auth_start_degraded_limit_per_min,omitempty"`
	PreAuthInvalidLimitPerMin       int                      `yaml:"pre_auth_invalid_limit_per_min,omitempty"`
	JITRequireMembership            *bool                    `yaml:"jit_require_membership,omitempty"`
	ExternalAuthorizer              ExternalAuthorizerConfig `yaml:"external_authorizer,omitempty"`
}

// JITRequireMembershipEnabled reports whether JIT provisioning requires issuer org authorization or membership.
// Defaults to true when unset.
func (a AuthConfig) JITRequireMembershipEnabled() bool {
	if a.JITRequireMembership == nil {
		return true
	}
	return *a.JITRequireMembership
}

// RouterConfig configures intelligent model routing, retries, cooldowns, fallbacks, hedging, and scheduling.
type RouterConfig struct {
	DefaultFastAlias               string                  `yaml:"default_fast_alias" json:"default_fast_alias"`
	DefaultReasoningAlias          string                  `yaml:"default_reasoning_alias" json:"default_reasoning_alias"`
	DefaultCodingAlias             string                  `yaml:"default_coding_alias" json:"default_coding_alias"`
	ComplexityThreshold            float64                 `yaml:"complexity_threshold" json:"complexity_threshold"`
	LongContextTokens              int                     `yaml:"long_context_tokens" json:"long_context_tokens"`
	DefaultMaxRetries              int                     `yaml:"default_max_retries" json:"default_max_retries"`
	BaseRetryDelay                 time.Duration           `yaml:"base_retry_delay" json:"base_retry_delay"`
	MaxRetryDelay                  time.Duration           `yaml:"max_retry_delay" json:"max_retry_delay"`
	DefaultCooldown                time.Duration           `yaml:"default_cooldown" json:"default_cooldown"`
	FailureWindow                  time.Duration           `yaml:"failure_window" json:"failure_window"`
	FailureThreshold               int                     `yaml:"failure_threshold" json:"failure_threshold"`
	DefaultFallbacks               []domain.FallbackTarget `yaml:"default_fallbacks,omitempty" json:"default_fallbacks,omitempty"`
	MaxFallbackDepth               int                     `yaml:"max_fallback_depth" json:"max_fallback_depth"`
	RetryPolicy                    domain.RetryPolicy      `yaml:"retry_policy,omitempty" json:"retry_policy,omitempty"`
	CooldownPolicy                 domain.CooldownPolicy   `yaml:"cooldown_policy,omitempty" json:"cooldown_policy,omitempty"`
	EnableMidStreamContinuation    bool                    `yaml:"enable_mid_stream_continuation" json:"enable_mid_stream_continuation"`
	MaxStreamContinuations         int                     `yaml:"max_stream_continuations" json:"max_stream_continuations"`
	HealthStalenessThreshold       time.Duration           `yaml:"health_staleness_threshold" json:"health_staleness_threshold"`
	RoutingSnapshotTTL             time.Duration           `yaml:"routing_snapshot_ttl,omitempty" json:"routing_snapshot_ttl,omitempty"`
	StrictCapacityFiltering        bool                    `yaml:"strict_capacity_filtering" json:"strict_capacity_filtering"`
	ProviderBudgets                map[string]int64        `yaml:"provider_budgets,omitempty" json:"provider_budgets,omitempty"`
	SessionAffinityTTL             time.Duration           `yaml:"session_affinity_ttl" json:"session_affinity_ttl"`
	SessionAffinityRepinOnFailover bool                    `yaml:"session_affinity_repin_on_failover" json:"session_affinity_repin_on_failover"`
	PromptCacheAffinity            bool                    `yaml:"prompt_cache_affinity" json:"prompt_cache_affinity"`
	PreRouterMode                  string                  `yaml:"pre_router_mode,omitempty" json:"pre_router_mode,omitempty"`
	SemanticRouter                 SemanticRouterConfig    `yaml:"semantic_router,omitempty" json:"semantic_router,omitempty"`
	Bandit                         BanditConfig            `yaml:"bandit,omitempty" json:"bandit,omitempty"`
	HedgeDelayMs                   int                     `yaml:"hedge_delay_ms" json:"hedge_delay_ms"`
	MaxHedgeConcurrency            int                     `yaml:"max_hedge_concurrency" json:"max_hedge_concurrency"`
	Scheduler                      SchedulerConfig         `yaml:"scheduler,omitempty" json:"scheduler,omitempty"`
	PriorityCapacity               PriorityCapacityConfig  `yaml:"priority_capacity,omitempty" json:"priority_capacity,omitempty"`
	LatencyTolerancePct            float64                 `yaml:"latency_tolerance_pct,omitempty" json:"latency_tolerance_pct,omitempty"`
	MaxHonoredRetryAfter           time.Duration           `yaml:"max_honored_retry_after,omitempty" json:"max_honored_retry_after,omitempty"`
	DisableCooldowns               bool                    `yaml:"disable_cooldowns,omitempty" json:"disable_cooldowns,omitempty"`
	FallbackOnSaturation           bool                    `yaml:"fallback_on_saturation,omitempty" json:"fallback_on_saturation,omitempty"`
	DropUnsupportedParams          bool                    `yaml:"drop_unsupported_params,omitempty" json:"drop_unsupported_params,omitempty"`
	FallbackOnUnsupportedParams    bool                    `yaml:"fallback_on_unsupported_params,omitempty" json:"fallback_on_unsupported_params,omitempty"`
	AllowStrategyOverride          bool                    `yaml:"allow_strategy_override,omitempty" json:"allow_strategy_override,omitempty"`
	DebugRoutingHeaders            bool                    `yaml:"debug_routing_headers,omitempty" json:"debug_routing_headers,omitempty"`
	MaxModelAliases                int                     `yaml:"max_model_aliases" json:"max_model_aliases"`
	AllowClientHedgeOverride       bool                    `yaml:"allow_client_hedge_override" json:"allow_client_hedge_override"`
	MinHedgeDelayMs                int                     `yaml:"min_hedge_delay_ms" json:"min_hedge_delay_ms"`
	TimeoutRetriesOverride         *int                    `yaml:"timeout_retries,omitempty" json:"timeout_retries,omitempty"`
}

// SemanticRouterConfig configures embedding-based semantic pre-routing.
type SemanticRouterConfig struct {
	Enabled             bool                  `yaml:"enabled" json:"enabled"`
	EmbeddingModel      string                `yaml:"embedding_model,omitempty" json:"embedding_model,omitempty"`
	SimilarityThreshold float64               `yaml:"similarity_threshold,omitempty" json:"similarity_threshold,omitempty"`
	Timeout             time.Duration         `yaml:"timeout,omitempty" json:"timeout,omitempty"`
	Routes              []SemanticRouteConfig `yaml:"routes,omitempty" json:"routes,omitempty"`
}

// SemanticRouteConfig defines an intent route for semantic pre-routing.
type SemanticRouteConfig struct {
	Name        string   `yaml:"name" json:"name"`
	TargetModel string   `yaml:"target_model" json:"target_model"`
	Utterances  []string `yaml:"utterances,omitempty" json:"utterances,omitempty"`
	Description string   `yaml:"description,omitempty" json:"description,omitempty"`
}

// BanditConfig configures Thompson-sampling adaptive bandit pre-routing.
type BanditConfig struct {
	Enabled         bool          `yaml:"enabled" json:"enabled"`
	DefaultAlpha    float64       `yaml:"default_alpha,omitempty" json:"default_alpha,omitempty"`
	DefaultBeta     float64       `yaml:"default_beta,omitempty" json:"default_beta,omitempty"`
	ExplorationRate float64       `yaml:"exploration_rate,omitempty" json:"exploration_rate,omitempty"`
	DecayHalfLife   time.Duration `yaml:"decay_half_life,omitempty" json:"decay_half_life,omitempty"`
	LatencyWeight   float64       `yaml:"latency_weight,omitempty" json:"latency_weight,omitempty"`
	CostWeight      float64       `yaml:"cost_weight,omitempty" json:"cost_weight,omitempty"`
	SyncInterval    time.Duration `yaml:"sync_interval,omitempty" json:"sync_interval,omitempty"`
	CandidateModels []string      `yaml:"candidate_models,omitempty" json:"candidate_models,omitempty"`
}

// SchedulerConfig configures bounded priority-queue request scheduling.
type SchedulerConfig struct {
	Enabled           bool          `yaml:"enabled" json:"enabled"`
	MaxQueueDepth     int           `yaml:"max_queue_depth,omitempty" json:"max_queue_depth,omitempty"`
	MaxWaitTime       time.Duration `yaml:"max_wait_time,omitempty" json:"max_wait_time,omitempty"`
	DefaultPriority   int           `yaml:"default_priority,omitempty" json:"default_priority,omitempty"`
	MaxParallelWaitMs int           `yaml:"max_parallel_wait_ms,omitempty" json:"max_parallel_wait_ms,omitempty"`
}

// PriorityCapacityConfig configures saturation-aware dynamic priority capacity sharing.
type PriorityCapacityConfig struct {
	Enabled               bool          `yaml:"enabled" json:"enabled"`
	SaturationThreshold   float64       `yaml:"saturation_threshold,omitempty" json:"saturation_threshold,omitempty"`
	ActiveCallerTTL       time.Duration `yaml:"active_caller_ttl,omitempty" json:"active_caller_ttl,omitempty"`
	WindowDuration        time.Duration `yaml:"window_duration,omitempty" json:"window_duration,omitempty"`
	DefaultWeight         float64       `yaml:"default_weight,omitempty" json:"default_weight,omitempty"`
	DefaultBorrowMultiple float64       `yaml:"default_borrow_multiple,omitempty" json:"default_borrow_multiple,omitempty"`
}

// RateLimitConfig configures Redis-backed RPM/TPM/concurrency rate limiting and agent session defaults.
type RateLimitConfig struct {
	Enabled                            bool          `yaml:"enabled" json:"enabled"`
	FallbackToLocalOnOutage            bool          `yaml:"fallback_to_local_on_outage" json:"fallback_to_local_on_outage"`
	WindowSeconds                      int           `yaml:"window_seconds" json:"window_seconds"`
	ConcurrencyTTLSec                  int           `yaml:"concurrency_ttl_sec" json:"concurrency_ttl_sec"`
	DefaultEstimatedTPM                int           `yaml:"default_estimated_tpm" json:"default_estimated_tpm"`
	QuotaRecoveryMode                  string        `yaml:"quota_recovery_mode" json:"quota_recovery_mode"`
	RedisTimeout                       time.Duration `yaml:"redis_timeout" json:"redis_timeout"`
	GlobalRPMLimit                     int           `yaml:"global_rpm_limit" json:"global_rpm_limit"`
	GlobalTPMLimit                     int           `yaml:"global_tpm_limit" json:"global_tpm_limit"`
	GlobalMaxConcurrent                int           `yaml:"global_max_concurrent" json:"global_max_concurrent"`
	DefaultAgentSessionMaxIterations   int           `yaml:"default_agent_session_max_iterations" json:"default_agent_session_max_iterations"`
	DefaultAgentSessionMaxBudgetMicros int64         `yaml:"default_agent_session_max_budget_micros" json:"default_agent_session_max_budget_micros"`
	DefaultAgentSessionTTLSec          int           `yaml:"default_agent_session_ttl_sec" json:"default_agent_session_ttl_sec"`
	DynamicOnUpstream429               bool          `yaml:"dynamic_on_upstream_429" json:"dynamic_on_upstream_429"`
}

// FinOpsConfig configures asynchronous spend-outbox batching and soft-budget webhook notifications.
type FinOpsConfig struct {
	ChannelBufferSize         int           `yaml:"channel_buffer_size"`
	BatchSize                 int           `yaml:"batch_size"`
	FlushInterval             time.Duration `yaml:"flush_interval"`
	WorkerCount               int           `yaml:"worker_count"`
	SoftBudgetWebhookURL      string        `yaml:"soft_budget_webhook_url,omitempty"`
	SoftBudgetCooldownSec     int           `yaml:"soft_budget_cooldown_sec,omitempty"`
	BudgetExceededThrottlePct float64       `yaml:"budget_exceeded_throttle_pct,omitempty"`
	AttestedZeroCostAdmission string        `yaml:"attested_zero_cost_admission,omitempty"` // "allow" (default) or "deny"
	SpendLogRetentionDays     int           `yaml:"spend_log_retention_days,omitempty"`     // 0 disables pruning
	MaxSummaryWindowDays      int           `yaml:"max_summary_window_days,omitempty"`
}

// BatchConfig configures durable leased asynchronous batch workers.
type BatchConfig struct {
	DurableWorkers                bool          `yaml:"durable_workers"`
	WorkerCount                   int           `yaml:"worker_count"`
	MaxConcurrentPerOrg           int           `yaml:"max_concurrent_per_org"`
	LeaseDuration                 time.Duration `yaml:"lease_duration"`
	MaxOutputBytes                int64         `yaml:"max_output_bytes"`
	AllowLocalStorageMultiReplica bool          `yaml:"allow_local_storage_multi_replica"`
}

// DiscoveryConfig configures background model lifecycle and pricing discovery polling.
type DiscoveryConfig struct {
	Enabled      bool          `yaml:"enabled"`
	SyncInterval time.Duration `yaml:"sync_interval"`
	AutoApprove  bool          `yaml:"auto_approve"`
}

// Supported response cache backend types and RediSearch vector algorithms.
const (
	CacheTypeLocal         = "local"
	CacheTypeRedis         = "redis"
	CacheTypeRedisSemantic = "redis-semantic"

	VectorAlgorithmHNSW = "HNSW"
	VectorAlgorithmFLAT = "FLAT"
)

// SemanticCacheConfig configures Redis Vector Similarity Search semantic caching.
type SemanticCacheConfig struct {
	EmbeddingModel      string        `yaml:"embedding_model" json:"embedding_model"`
	SimilarityThreshold float64       `yaml:"similarity_threshold" json:"similarity_threshold"`
	IndexName           string        `yaml:"index_name" json:"index_name"`
	VectorAlgorithm     string        `yaml:"vector_algorithm" json:"vector_algorithm"`
	EmbeddingTimeout    time.Duration `yaml:"embedding_timeout" json:"embedding_timeout"`
	MaxMessages         int           `yaml:"max_messages" json:"max_messages"`
	MaxInputChars       int           `yaml:"max_input_chars" json:"max_input_chars"`
}

// CacheConfig configures single-backend response caching ("local", "redis", or "redis-semantic").
type CacheConfig struct {
	Enabled               bool                `yaml:"enabled" json:"enabled"`
	Type                  string              `yaml:"type" json:"type"`
	DefaultTTL            time.Duration       `yaml:"default_ttl" json:"default_ttl"`
	Namespace             string              `yaml:"namespace" json:"namespace"`
	MaxEntries            int                 `yaml:"max_entries" json:"max_entries"`
	MaxL1Entries          int                 `yaml:"max_l1_entries,omitempty" json:"-"` // Silent deprecated YAML alias for MaxEntries
	MaxItemBytes          int                 `yaml:"max_item_bytes" json:"max_item_bytes"`
	ExcludedCallTypes     []string            `yaml:"excluded_call_types,omitempty" json:"excluded_call_types,omitempty"`
	RedisAddr             string              `yaml:"redis_addr,omitempty" json:"redis_addr,omitempty"`
	RedisAddrs            []string            `yaml:"redis_addrs,omitempty" json:"redis_addrs,omitempty"`
	RedisMasterName       string              `yaml:"redis_master_name,omitempty" json:"redis_master_name,omitempty"`
	RedisPass             string              `yaml:"redis_pass,omitempty" json:"-"`
	RedisDB               int                 `yaml:"redis_db,omitempty" json:"redis_db,omitempty"`
	RedisTLS              bool                `yaml:"redis_tls,omitempty" json:"redis_tls,omitempty"`
	RedisTLSCAFile        string              `yaml:"redis_tls_ca_file,omitempty" json:"redis_tls_ca_file,omitempty"`
	RedisTLSCertFile      string              `yaml:"redis_tls_cert_file,omitempty" json:"redis_tls_cert_file,omitempty"`
	RedisTLSKeyFile       string              `yaml:"redis_tls_key_file,omitempty" json:"redis_tls_key_file,omitempty"`
	RedisTLSServerName    string              `yaml:"redis_tls_server_name,omitempty" json:"redis_tls_server_name,omitempty"`
	AllowInsecureRedisTLS bool                `yaml:"allow_insecure_redis_tls,omitempty" json:"allow_insecure_redis_tls,omitempty"`
	Semantic              SemanticCacheConfig `yaml:"semantic,omitempty" json:"semantic,omitempty"`
}

// Default returns a production-ready default configuration.
func Default() *Config {
	return &Config{
		Providers: ProvidersConfig{
			RequestTimeout:        2 * time.Minute,
			ResponseHeaderTimeout: 2 * time.Minute,
			StreamIdleTimeout:     2 * time.Minute,
			MaxIdleConns:          256,
			MaxIdleConnsPerHost:   64,
			MaxConnsPerHost:       256,
		},
		Server: ServerConfig{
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
		},
		Realtime: RealtimeConfig{
			MaxSessionDuration: 30 * time.Minute,
			IdleTimeout:        5 * time.Minute,
			WriteTimeout:       10 * time.Second,
			PingInterval:       30 * time.Second,
		},
		Orchestrator: OrchestratorConfig{
			MaxSpendMicros: 0,
		},
		Logging: LogConfig{
			Level:     "info",
			Format:    "text",
			AddSource: false,
		},
		OTel: OTelConfig{
			ServiceName: "ai-gateway-go",
			Timeout:     defaultOTLPTimeout,
			Metrics: OTelMetricsConfig{
				ExportInterval: 60 * time.Second,
			},
			Logs: OTelLogsConfig{
				MinLevel: defaultOTLPLogsLevel,
			},
		},
		Health: HealthConfig{
			ProbeInterval: 60 * time.Second,
			ProbeTimeout:  5 * time.Second,
		},
		Storage: StorageConfig{
			Mode:        "memory",
			PostgresDSN: "",
			RedisAddr:   "localhost:6379",
			RedisDB:     0,
		},
		Auth: AuthConfig{
			MasterAdminKey:          "",
			MasterEncryptionKey:     "",
			DefaultOrgID:            "org_default",
			L1CacheTTL:              15 * time.Second,
			L2CacheTTL:              5 * time.Minute,
			KeyRotationPollInterval: 1 * time.Minute,
			KeyRotationGracePeriod:  24 * time.Hour,
		},
		Router: RouterConfig{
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
		},
		RateLimit: RateLimitConfig{
			Enabled:             true,
			WindowSeconds:       60,
			ConcurrencyTTLSec:   300,
			DefaultEstimatedTPM: 128,
			QuotaRecoveryMode:   "multi_stage",
			RedisTimeout:        50 * time.Millisecond,
		},
		Audit: AuditConfig{
			RetentionDays: 365,
		},
		FinOps: FinOpsConfig{
			ChannelBufferSize:         16384,
			BatchSize:                 250,
			FlushInterval:             500 * time.Millisecond,
			WorkerCount:               2,
			SoftBudgetCooldownSec:     3600,
			BudgetExceededThrottlePct: 0.10,
			AttestedZeroCostAdmission: "allow",
			SpendLogRetentionDays:     90,
			MaxSummaryWindowDays:      90,
		},
		Batch: BatchConfig{
			DurableWorkers:      true,
			WorkerCount:         4,
			MaxConcurrentPerOrg: 2,
			LeaseDuration:       60 * time.Second,
			MaxOutputBytes:      128 << 20, // 128 MiB streamed to disk; never buffered in RAM.
		},
		Discovery: DiscoveryConfig{
			Enabled:      true,
			SyncInterval: 6 * time.Hour,
			AutoApprove:  false,
		},
		Cache: CacheConfig{
			Enabled:           true,
			Type:              CacheTypeLocal,
			DefaultTTL:        1 * time.Hour,
			Namespace:         "gw:cache",
			MaxEntries:        4096,
			MaxItemBytes:      1 << 20, // 1 MiB
			ExcludedCallTypes: []string{"embedding"},
			Semantic: SemanticCacheConfig{
				SimilarityThreshold: 0.90,
				IndexName:           "gw_semantic_cache_idx",
				VectorAlgorithm:     VectorAlgorithmHNSW,
				EmbeddingTimeout:    2 * time.Second,
				MaxMessages:         4,
				MaxInputChars:       8000,
			},
		},
		Security: SecurityConfig{
			MCPScopedResourcePolicy: MCPScopedResourcePolicyDenyUnlessWildcard,
			Network: NetworkSecurityConfig{
				OutboundSSRF: OutboundSSRFConfig{
					AllowPrivateNetworks: false,
					AllowedPrivateCIDRs:  nil,
					AllowInsecureHTTP:    false,
					AllowedSchemes:       []string{"https", "http"},
					BlockedIPs:           []string{"169.254.169.254"},
					DialTimeout:          10 * time.Second,
					MaxRedirects:         3,
				},
				InboundCaller: InboundCallerConfig{
					ExposeOnPublicInternet: false,
					AllowedClientCIDRs:     nil,
				},
			},
		},
		MCP: MCPConfig{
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
		},
		A2A: A2AConfig{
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
		},
	}
}

// Load loads configuration from an optional YAML file path and overrides with environment variables.
// Load reads configuration from an optional YAML file, applies environment overrides,
// and validates the resulting configuration.
func Load(path string) (*Config, error) {
	return loadWithDefaultEnv(path, "", true)
}

// LoadWithDefaultEnvironment loads configuration like Load, applying defaultEnv
// when neither the config file nor server.environment specifies one.
func LoadWithDefaultEnvironment(path, defaultEnv string) (*Config, error) {
	return loadWithDefaultEnv(path, defaultEnv, true)
}

// LoadUnvalidated loads configuration from YAML and environment overrides without
// running Validate(), allowing callers such as the embedded SDK to apply programmatic
// options before invoking cfg.Validate().
func LoadUnvalidated(path, defaultEnv string) (*Config, error) {
	return loadWithDefaultEnv(path, defaultEnv, false)
}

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

func loadWithDefaultEnv(path, defaultEnv string, runValidate bool) (*Config, error) {
	cfg := Default()
	if path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read config file %s: %w", path, err)
		}
		// Clear MaxEntries before YAML decode so the silent deprecated max_l1_entries
		// alias takes effect whenever max_entries is omitted; applyDefaults restores 4096.
		cfg.Cache.MaxEntries = 0
		var redisProbe struct {
			Storage struct {
				RedisAddr  string   `yaml:"redis_addr"`
				RedisAddrs []string `yaml:"redis_addrs"`
			} `yaml:"storage"`
			Redis *LegacyRedisConfig `yaml:"redis"`
		}
		_ = yaml.Unmarshal(data, &redisProbe)
		if strings.TrimSpace(redisProbe.Storage.RedisAddr) != "" || len(redisProbe.Storage.RedisAddrs) > 0 || redisProbe.Redis != nil {
			cfg.storageRedisExplicit = true
		}
		dec := yaml.NewDecoder(bytes.NewReader(data))
		dec.KnownFields(true)
		if err := dec.Decode(cfg); err != nil {
			return nil, fmt.Errorf("parse config yaml: %w", err)
		}
		cfg.applyLegacyCompatibilityBlocks()
	}
	if cfg.Server.Environment == "" && defaultEnv != "" {
		cfg.Server.Environment = defaultEnv
	}

	cfg.applyServerAndStorageEnvOverrides()
	cfg.applyObservabilityAndHealthEnvOverrides()
	cfg.applyAuthEnvOverrides()
	cfg.applyRouterEnvOverrides()
	cfg.applyCacheEnvOverrides()
	cfg.applyRateLimitEnvOverrides()
	cfg.applyFinOpsAndProtocolEnvOverrides()
	cfg.resolveSecretEnvValues()

	if cfg.envErr != nil {
		return nil, cfg.envErr
	}
	if runValidate {
		if err := cfg.Validate(); err != nil {
			return nil, err
		}
	}
	return cfg, nil
}

// applyLegacyCompatibilityBlocks maps the deprecated top-level database: and
// redis: YAML blocks used by pkg/gateway/sdk.go into storage.* settings.
func (c *Config) applyLegacyCompatibilityBlocks() {
	if c.Database != nil {
		dsn := strings.TrimSpace(c.Database.URL)
		if dsn == "" {
			dsn = strings.TrimSpace(c.Database.DSN)
		}
		if dsn != "" {
			c.Storage.PostgresDSN = dsn
			if strings.TrimSpace(c.Storage.Mode) == "" || c.Storage.Mode == "memory" {
				c.Storage.Mode = "postgres"
			}
		}
		slog.Warn("Deprecated top-level database config block detected; migrate to storage.postgres_dsn",
			slog.String("component", "config"),
			slog.String("deprecated_key", "database"),
		)
	}
	if c.Redis != nil {
		c.storageRedisExplicit = true
		url := strings.TrimSpace(c.Redis.URL)
		addr := strings.TrimSpace(c.Redis.Addr)
		switch {
		case url != "":
			c.Storage.RedisAddr = url
		case addr != "":
			c.Storage.RedisAddr = addr
		}
		if len(c.Redis.Addrs) > 0 && len(c.Storage.RedisAddrs) == 0 {
			c.Storage.RedisAddrs = append([]string(nil), c.Redis.Addrs...)
		}
		slog.Warn("Deprecated top-level redis config block detected; migrate to storage.redis_addr or storage.redis_addrs",
			slog.String("component", "config"),
			slog.String("deprecated_key", "redis"),
		)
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
	c.envInt("GATEWAY_PORT", &c.Server.Port)
	c.envInt("GATEWAY_GRPC_PORT", &c.Server.GRPCPort)
	envTrimStr("GATEWAY_GRPC_TLS_CERT_FILE", &c.Server.GRPCTLSCertFile)
	envTrimStr("GATEWAY_GRPC_TLS_KEY_FILE", &c.Server.GRPCTLSKeyFile)
	c.envBool("GATEWAY_GRPC_ALLOW_INSECURE_DEV", &c.Server.GRPCAllowInsecureDev)
	envTrimStr("GATEWAY_PUBLIC_BASE_URL", &c.Server.PublicBaseURL)
	if v := os.Getenv("GATEWAY_ALLOWED_HOSTS"); v != "" {
		if hosts := splitTrimCSV(v); len(hosts) > 0 {
			c.Server.AllowedHosts = hosts
		}
	}
	if v := os.Getenv("GATEWAY_CORS_ALLOWED_ORIGINS"); v != "" {
		if origins := splitTrimCSV(v); len(origins) > 0 {
			c.Server.CORSAllowedOrigins = origins
		}
	}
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
	if v := os.Getenv("GATEWAY_STORAGE_REDIS_ADDRS"); v != "" {
		if addrs := splitTrimCSV(v); len(addrs) > 0 {
			c.Storage.RedisAddrs = addrs
		}
	}
	if v := os.Getenv("GATEWAY_REDIS_ADDRS"); v != "" {
		if addrs := splitTrimCSV(v); len(addrs) > 0 {
			c.Storage.RedisAddrs = addrs
		}
	}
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
	if v, ok := os.LookupEnv("GATEWAY_CACHE_EXCLUDED_CALL_TYPES"); ok {
		c.Cache.ExcludedCallTypes = splitTrimCSV(v)
	}
	envTrimStr("GATEWAY_CACHE_REDIS_ADDR", &c.Cache.RedisAddr)
	if v := os.Getenv("GATEWAY_CACHE_REDIS_ADDRS"); v != "" {
		if addrs := splitTrimCSV(v); len(addrs) > 0 {
			c.Cache.RedisAddrs = addrs
		}
	}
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
	if v := os.Getenv("GATEWAY_SECURITY_SSRF_ALLOWED_PRIVATE_CIDRS"); v != "" {
		if cidrs := splitTrimCSV(v); len(cidrs) > 0 {
			c.Security.Network.OutboundSSRF.AllowedPrivateCIDRs = cidrs
		}
	}
	if v := os.Getenv("GATEWAY_SECURITY_SSRF_NAT64_PREFIXES"); v != "" {
		if prefixes := splitTrimCSV(v); len(prefixes) > 0 {
			c.Security.Network.OutboundSSRF.NAT64Prefixes = prefixes
		}
	}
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

func (c *Config) validateStorage() error {
	switch c.Storage.Mode {
	case "memory":
		if c.isNonDevEnvironment() && !c.Storage.AllowUnsafeMemoryInProduction {
			return fmt.Errorf("security violation: storage.mode=memory in %q requires storage.allow_unsafe_memory_in_production=true", c.effectiveEnvironment())
		}
	case "postgres":
		if strings.TrimSpace(c.Storage.PostgresDSN) == "" {
			return fmt.Errorf("storage.mode=postgres requires storage.postgres_dsn")
		}
		poolConfig, err := pgxpool.ParseConfig(c.Storage.PostgresDSN)
		if err != nil {
			return errors.New("invalid storage.postgres_dsn: check PostgreSQL connection parameters and TLS files")
		}
		if c.isNonDevEnvironment() && !c.Storage.AllowInsecurePostgresTLS {
			if !verifiesPostgresTLS(poolConfig.ConnConfig.TLSConfig) {
				return postgresTLSRequired()
			}
			for _, fallback := range poolConfig.ConnConfig.Fallbacks {
				if !verifiesPostgresTLS(fallback.TLSConfig) {
					return postgresTLSRequired()
				}
			}
		}
	default:
		return fmt.Errorf("unsupported storage.mode %q: expected memory or postgres", c.Storage.Mode)
	}
	return c.validateRedisSecurity()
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

// pgx uses a custom certificate-chain verifier for verify-ca.
func verifiesPostgresTLS(cfg *tls.Config) bool {
	return cfg != nil && (!cfg.InsecureSkipVerify || cfg.VerifyPeerCertificate != nil)
}

func postgresTLSRequired() error {
	return errors.New("storage.postgres_dsn requires verified PostgreSQL TLS (sslmode=verify-full or verify-ca); set storage.allow_insecure_postgres_tls only for temporary compatibility")
}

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

func (c *Config) applyProviderAndCacheDefaults() {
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
		return fmt.Errorf("storage.redis_pass contains an unresolved environment variable reference")
	}
	if isUnresolvedEnvReference(c.Cache.RedisPass) {
		return fmt.Errorf("cache.redis_pass contains an unresolved environment variable reference")
	}
	if !c.Cache.Enabled {
		return nil
	}
	cacheAddrs := append([]string(nil), c.Cache.RedisAddrs...)
	if len(cacheAddrs) == 0 && strings.TrimSpace(c.Cache.RedisAddr) != "" {
		cacheAddrs = []string{strings.TrimSpace(c.Cache.RedisAddr)}
	}
	cacheHasCustomTLS := strings.TrimSpace(c.Cache.RedisTLSCAFile) != "" ||
		strings.TrimSpace(c.Cache.RedisTLSCertFile) != "" ||
		strings.TrimSpace(c.Cache.RedisTLSKeyFile) != "" ||
		strings.TrimSpace(c.Cache.RedisTLSServerName) != ""
	if (strings.TrimSpace(c.Cache.RedisTLSCertFile) != "") != (strings.TrimSpace(c.Cache.RedisTLSKeyFile) != "") {
		return fmt.Errorf("cache.redis_tls_cert_file and cache.redis_tls_key_file must both be set when configuring client TLS")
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
		if _, err := os.Stat(strings.TrimSpace(c.Cache.RedisTLSKeyFile)); err != nil {
			return fmt.Errorf("cache.redis_tls_key_file %q is not readable: %w", strings.TrimSpace(c.Cache.RedisTLSKeyFile), err)
		}
	}
	if len(cacheAddrs) > 0 && c.isNonDevEnvironment() && !c.Cache.AllowInsecureRedisTLS {
		if err := validateRedisTLSAddrs("cache", cacheAddrs, c.Cache.RedisTLS || cacheHasCustomTLS, "cache.redis_tls=true", "cache.allow_insecure_redis_tls", c.effectiveEnvironment()); err != nil {
			return err
		}
	}
	hasRedis := len(cacheAddrs) > 0 ||
		strings.TrimSpace(c.Storage.RedisAddr) != "" || len(c.Storage.RedisAddrs) > 0
	if (c.Cache.Type == CacheTypeRedis || c.Cache.Type == CacheTypeRedisSemantic) && !hasRedis {
		return fmt.Errorf("cache.type=%q requires cache.redis_addr/redis_addrs or storage.redis_addr/redis_addrs", c.Cache.Type)
	}
	if c.Cache.Type == CacheTypeRedisSemantic {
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
	}
	return nil
}

func (c *Config) validateRouterAndModelList() error {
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
	if c.Router.SemanticRouter.SimilarityThreshold < 0 || c.Router.SemanticRouter.SimilarityThreshold > 1 {
		return fmt.Errorf("invalid router.semantic_router.similarity_threshold: %v", c.Router.SemanticRouter.SimilarityThreshold)
	}
	if c.Router.Bandit.DefaultAlpha < 0 || c.Router.Bandit.DefaultBeta < 0 {
		return fmt.Errorf("invalid router.bandit priors: alpha=%v beta=%v", c.Router.Bandit.DefaultAlpha, c.Router.Bandit.DefaultBeta)
	}
	return nil
}

func (c *Config) validateFinOpsAndTracing() error {
	switch mode := strings.ToLower(strings.TrimSpace(c.RateLimit.QuotaRecoveryMode)); mode {
	case "", "multi_stage":
		c.RateLimit.QuotaRecoveryMode = "multi_stage"
	case "off", "all":
		c.RateLimit.QuotaRecoveryMode = mode
	default:
		return fmt.Errorf("unsupported rate_limit.quota_recovery_mode %q: expected off, multi_stage, or all", mode)
	}
	if rawWebhook := strings.TrimSpace(c.FinOps.SoftBudgetWebhookURL); rawWebhook != "" {
		u, err := url.Parse(rawWebhook)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return fmt.Errorf("invalid finops.soft_budget_webhook_url %q: must be a valid http or https URL", c.FinOps.SoftBudgetWebhookURL)
		}
		if err := requireHTTPSInNonDev(rawWebhook, "finops.soft_budget_webhook_url", c.isNonDevEnvironment(), c.effectiveEnvironment()); err != nil {
			return err
		}
		c.FinOps.SoftBudgetWebhookURL = rawWebhook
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

	if err := c.validateOTelConfig(); err != nil {
		return err
	}
	if isUnresolvedEnvReference(c.Audit.SIEMWebhook.Secret) {
		return errors.New("audit.siem_webhook.secret contains an unresolved environment variable reference")
	}
	if isUnresolvedEnvReference(c.Audit.SIEMWebhook.AuthHeader) {
		return errors.New("audit.siem_webhook.auth_header contains an unresolved environment variable reference")
	}
	if siemURL := strings.TrimSpace(c.Audit.SIEMWebhook.URL); c.Audit.SIEMWebhook.Enabled || siemURL != "" {
		if siemURL == "" {
			return errors.New("audit.siem_webhook.url is required when audit.siem_webhook.enabled is true")
		}
		u, err := url.Parse(siemURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || strings.TrimSpace(u.Host) == "" {
			return errors.New("audit.siem_webhook.url must be a valid http or https URL with a non-empty host")
		}
		if u.User != nil {
			return errors.New("audit.siem_webhook.url must not contain embedded userinfo credentials; configure audit.siem_webhook.auth_header or secret instead")
		}
		if u.RawQuery != "" || u.ForceQuery {
			return errors.New("audit.siem_webhook.url must not contain query parameters; configure audit.siem_webhook.auth_header or secret instead")
		}
		if err := requireHTTPSInNonDev(siemURL, "audit.siem_webhook.url", c.isNonDevEnvironment(), c.effectiveEnvironment()); err != nil {
			return err
		}
	}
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
	if rawBase := strings.TrimSpace(c.Server.PublicBaseURL); rawBase != "" {
		u, err := url.Parse(rawBase)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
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
	for i, rawOrigin := range c.Server.CORSAllowedOrigins {
		origin := strings.TrimSpace(rawOrigin)
		if origin == "" {
			continue
		}
		if strings.EqualFold(origin, "null") {
			return fmt.Errorf("security violation: server.cors_allowed_origins cannot contain \"null\" origin")
		}
		if origin == "*" {
			if c.Server.CORSAllowCredentials {
				return fmt.Errorf("security violation: server.cors_allow_credentials cannot be true when server.cors_allowed_origins contains \"*\"")
			}
			if c.isNonDevEnvironment() {
				return fmt.Errorf("security violation: server.cors_allowed_origins cannot contain wildcard \"*\" in %q environment", c.effectiveEnvironment())
			}
			c.Server.CORSAllowedOrigins[i] = origin
			continue
		}
		u, err := url.Parse(origin)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
			return fmt.Errorf("invalid server.cors_allowed_origins entry %q: must be an http or https origin (scheme://host[:port]) without path, query, or fragment", rawOrigin)
		}
		if c.isNonDevEnvironment() && u.Scheme != "https" {
			return fmt.Errorf("security violation: server.cors_allowed_origins entry %q must use https in %q environment", rawOrigin, c.effectiveEnvironment())
		}
		c.Server.CORSAllowedOrigins[i] = origin
	}
	if c.Server.GRPCPort < 0 || c.Server.GRPCPort > 65535 {
		return fmt.Errorf("invalid server.grpc_port: %d", c.Server.GRPCPort)
	}
	if err := c.validateGRPCServer(); err != nil {
		return err
	}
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
		return fmt.Errorf("invalid realtime timeouts: must be non-negative")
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
	return validateTrustedRealIPHeader(c.Server.TrustedRealIPHeader)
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

func (c *Config) effectiveEnvironment() string {
	env := strings.ToLower(strings.TrimSpace(c.Server.Environment))
	for _, candidate := range []string{os.Getenv("ENV"), os.Getenv("GATEWAY_ENV")} {
		candidate = strings.ToLower(strings.TrimSpace(candidate))
		if candidate != "" {
			env = candidate
		}
	}
	return env
}

func (c *Config) isNonDevEnvironment() bool {
	env := c.effectiveEnvironment()
	return env != "development" && env != "test"
}

// IsNonDevEnvironment reports whether the effective gateway environment is outside development and test.
func (c *Config) IsNonDevEnvironment() bool {
	return c.isNonDevEnvironment()
}

// EffectiveEnvironment returns the resolved runtime environment name (including ENV / GATEWAY_ENV overrides).
func (c *Config) EffectiveEnvironment() string {
	return c.effectiveEnvironment()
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
		return fmt.Errorf("auth.auth_start_rate_limit_per_min cannot be negative")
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
	if isUnresolvedEnvReference(c.Auth.MasterAdminKey) {
		return fmt.Errorf("auth.master_admin_key contains an unresolved environment variable reference")
	}
	if isUnresolvedEnvReference(c.Auth.MasterEncryptionKey) {
		return fmt.Errorf("auth.master_encryption_key contains an unresolved environment variable reference")
	}
	if isUnresolvedEnvReference(c.Auth.SessionSecret) {
		return fmt.Errorf("auth.session_secret contains an unresolved environment variable reference")
	}
	if isUnresolvedEnvReference(c.Auth.Introspection.ClientSecret) {
		return fmt.Errorf("auth.introspection.client_secret contains an unresolved environment variable reference")
	}
	if len(c.Auth.MasterAdminKey) < 12 {
		return fmt.Errorf("auth.master_admin_key must be at least 12 characters")
	}
	if len(c.Auth.MasterEncryptionKey) < 32 {
		return fmt.Errorf("auth.master_encryption_key must be at least 32 bytes for AES-256-GCM")
	}
	if err := c.rejectKnownDefaultMasterKeys(); err != nil {
		return err
	}
	if trimmedSess := strings.TrimSpace(c.Auth.SessionSecret); trimmedSess != "" && len(trimmedSess) < 32 {
		return fmt.Errorf("auth.session_secret must be at least 32 bytes when configured")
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
	if err := c.validateProductionAuthSecrets(); err != nil {
		return err
	}
	if strings.TrimSpace(c.Auth.OIDCJWKSURL) != "" {
		if strings.TrimSpace(c.Auth.JWTIssuer) == "" {
			return fmt.Errorf("auth.jwt_issuer is required when OIDC authentication is enabled")
		}
		if strings.TrimSpace(c.Auth.JWTAudience) == "" {
			return fmt.Errorf("auth.jwt_audience is required when OIDC authentication is enabled")
		}
	}
	if err := validateOIDCIssuers(c.Auth.OIDCIssuers, c.isNonDevEnvironment(), c.effectiveEnvironment()); err != nil {
		return err
	}
	if err := validateSSOProviders(c.Auth.SSOProviders, c.Server.PublicBaseURL, c.isNonDevEnvironment(), c.effectiveEnvironment()); err != nil {
		return err
	}
	if err := validateIntrospectionConfig(c.Auth.Introspection, c.isNonDevEnvironment(), c.effectiveEnvironment()); err != nil {
		return err
	}
	if err := requireHTTPSInNonDev(c.Auth.OIDCJWKSURL, "auth.oidc_jwks_url", c.isNonDevEnvironment(), c.effectiveEnvironment()); err != nil {
		return err
	}
	if rawURL := strings.TrimSpace(c.Auth.ExternalAuthorizer.URL); rawURL != "" {
		u, err := url.Parse(rawURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return fmt.Errorf("invalid auth.external_authorizer.url %q: must be a valid http or https URL", c.Auth.ExternalAuthorizer.URL)
		}
		if err := requireHTTPSInNonDev(rawURL, "auth.external_authorizer.url", c.isNonDevEnvironment(), c.effectiveEnvironment()); err != nil {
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
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.Hostname() == "" {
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
			if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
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
		if strings.TrimSpace(sso.ClientID) == "" {
			return fmt.Errorf("auth.sso_providers[%d] (%q): client_id is required", i, id)
		}
		if isUnresolvedEnvReference(sso.ClientSecret) {
			return fmt.Errorf("auth.sso_providers[%d] (%q).client_secret contains an unresolved environment variable reference", i, id)
		}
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
			if raw := strings.TrimSpace(urlField.val); raw != "" {
				u, err := url.Parse(raw)
				if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
					return fmt.Errorf("auth.sso_providers[%d] (%q).%s must be a valid http or https URL", i, id, urlField.name)
				}
				if err := requireHTTPSInNonDev(raw, fmt.Sprintf("auth.sso_providers[%d] (%q).%s", i, id, urlField.name), nonDev, env); err != nil {
					return err
				}
			}
		}
		if nonDev {
			redirect := strings.TrimSpace(sso.RedirectURL)
			if redirect != "" {
				if u, err := url.Parse(redirect); err != nil || u.Scheme != "https" {
					return fmt.Errorf("security violation: auth.sso_providers[%d] (%q).redirect_url must use https in production", i, id)
				}
			} else {
				u, err := url.Parse(strings.TrimSpace(publicBaseURL))
				if err != nil || u.Scheme != "https" || u.Hostname() == "" {
					return fmt.Errorf("security violation: auth.sso_providers[%d] (%q) requires an https redirect_url or https server.public_base_url in production", i, id)
				}
			}
		}
		ptype := strings.ToLower(strings.TrimSpace(sso.Type))
		if ptype == "" {
			ptype = "oidc"
		}
		if ptype != "oidc" {
			return fmt.Errorf("auth.sso_providers[%d] (%q): unsupported type %q (only standard \"oidc\" is supported)", i, id, sso.Type)
		}
		hasDiscovery := strings.TrimSpace(sso.DiscoveryURL) != ""
		hasManual := strings.TrimSpace(sso.AuthorizationEndpoint) != "" && strings.TrimSpace(sso.TokenEndpoint) != ""
		hasIssuerURL := false
		if iss := strings.TrimSpace(sso.Issuer); iss != "" {
			if u, err := url.Parse(iss); err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != "" {
				hasIssuerURL = true
			}
		}
		if !hasDiscovery && !hasManual && !hasIssuerURL {
			return fmt.Errorf("auth.sso_providers[%d] (%q) requires discovery_url, an http(s) issuer, or authorization_endpoint + token_endpoint", i, id)
		}
		for _, alg := range sso.Algorithms {
			if !isAllowedOIDCAlgorithm(alg) {
				return fmt.Errorf("auth.sso_providers[%d] (%q).algorithms contains unsupported or symmetric algorithm %q", i, id, alg)
			}
		}
		if err := validateGroupRoleMappings(fmt.Sprintf("auth.sso_providers[%d] (%q)", i, id), sso.GroupRoleMappings, sso.RoleMappingStrategy); err != nil {
			return err
		}
	}
	return nil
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
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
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
	if c.isNonDevEnvironment() {
		env := c.effectiveEnvironment()
		ssrf := c.Security.Network.OutboundSSRF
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
	for _, cidr := range c.Security.Network.OutboundSSRF.AllowedPrivateCIDRs {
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
	for _, ipStr := range c.Security.Network.OutboundSSRF.BlockedIPs {
		if ip := net.ParseIP(strings.TrimSpace(ipStr)); ip == nil {
			return fmt.Errorf("invalid security.network.outbound_ssrf.blocked_ips %q: must be a valid IP address", ipStr)
		}
	}
	for _, rawPrefix := range c.Security.Network.OutboundSSRF.NAT64Prefixes {
		if _, err := netip.ParsePrefix(strings.TrimSpace(rawPrefix)); err != nil {
			return fmt.Errorf("invalid security.network.outbound_ssrf.nat64_prefixes %q: %w", rawPrefix, err)
		}
	}
	if _, err := ValidateEgressProxyURL(c.Security.Network.OutboundSSRF.EgressProxyURL); err != nil {
		return fmt.Errorf("invalid security.network.outbound_ssrf.egress_proxy_url: %w", err)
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

// ValidateEgressProxyURL parses and validates an optional outbound HTTP/HTTPS egress proxy URL.
// An empty input returns (nil, nil) to indicate direct dialing without a proxy.
func ValidateEgressProxyURL(raw string) (*url.URL, error) {
	if strings.ContainsAny(raw, "\r\n\x00\\") {
		return nil, errors.New("egress proxy URL must not contain control characters or backslashes")
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}
	for _, r := range trimmed {
		if r < 0x20 || r == 0x7f {
			return nil, errors.New("egress proxy URL must not contain control characters or backslashes")
		}
	}
	u, err := url.Parse(trimmed)
	if err != nil || u == nil {
		return nil, fmt.Errorf("malformed URL: %w", err)
	}
	scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
	if scheme != "http" && scheme != "https" {
		return nil, fmt.Errorf("unsupported scheme %q (must be http or https)", u.Scheme)
	}
	host := strings.TrimRight(strings.ToLower(strings.TrimSpace(u.Hostname())), ".")
	if host == "" {
		return nil, errors.New("proxy URL must include a non-empty host")
	}
	if err := validateProxyHostPort(u); err != nil {
		return nil, err
	}
	if u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return nil, errors.New("proxy URL must not contain a path, query, or fragment")
	}
	if isForbiddenProxyMetadataHost(host) {
		return nil, fmt.Errorf("proxy host %q targets a forbidden cloud metadata address", host)
	}
	return u, nil
}

func validateProxyHostPort(u *url.URL) error {
	rawHost := u.Host
	if strings.HasSuffix(rawHost, ":") {
		return errors.New("proxy URL contains an empty port")
	}
	portStr := u.Port()
	if portStr == "" {
		return nil
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("invalid port %q (must be 1-65535)", portStr)
	}
	return nil
}

func isForbiddenProxyMetadataHost(host string) bool {
	switch host {
	case "metadata.google.internal", "metadata", "instance-data", "metadata.azure.internal":
		return true
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	for _, blocked := range []string{"169.254.169.254", "fd00:ec2::254", "169.254.170.2", "169.254.170.23", "100.100.100.200"} {
		if ip.Equal(net.ParseIP(blocked)) {
			return true
		}
	}
	return false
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
	if c.MCP.Enabled {
		if c.MCP.AllowStdioServers {
			// Fail-closed until verified OS-level sandboxing is implemented.
			return fmt.Errorf("mcp.allow_stdio_servers is not permitted in Release 1: OS-level sandboxing (BL-02) is required before enabling subprocess execution")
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
	}

	if c.A2A.Enabled {
		if !c.A2A.EnableJSONRPC && !c.A2A.EnableHTTPJSON {
			return fmt.Errorf("a2a must enable at least one transport binding (enable_jsonrpc or enable_http_json)")
		}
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
			if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
				return fmt.Errorf("a2a.trusted_card_jwks[%q] must be a valid http or https URL", slug)
			}
			if err := requireHTTPSInNonDev(raw, fmt.Sprintf("a2a.trusted_card_jwks[%q]", slug), c.isNonDevEnvironment(), c.effectiveEnvironment()); err != nil {
				return err
			}
		}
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

// ResolveEnvValue resolves environment variable references such as:
//   - "os.environ/GEMINI_API_KEY" -> os.Getenv("GEMINI_API_KEY")
//   - "${GEMINI_API_KEY}"         -> os.Getenv("GEMINI_API_KEY")
//   - "$GEMINI_API_KEY"          -> os.Getenv("GEMINI_API_KEY")
//
// Literal values are returned unchanged.
func ResolveEnvValue(val string) string {
	v := strings.TrimSpace(val)
	if v == "" {
		return ""
	}
	if strings.HasPrefix(v, "os.environ/") {
		envKey := strings.TrimSpace(strings.TrimPrefix(v, "os.environ/"))
		return strings.TrimSpace(os.Getenv(envKey))
	}
	if strings.HasPrefix(v, "${") && strings.HasSuffix(v, "}") && len(v) > 3 {
		envKey := strings.TrimSpace(v[2 : len(v)-1])
		return strings.TrimSpace(os.Getenv(envKey))
	}
	if strings.HasPrefix(v, "$") && len(v) > 1 && !strings.Contains(v, " ") {
		envKey := strings.TrimSpace(v[1:])
		return strings.TrimSpace(os.Getenv(envKey))
	}
	return v
}

// NormalizeProvider normalizes any vendor alias or provider identifier string into GoRoute's canonical ProviderType.
func NormalizeProvider(raw string) domain.ProviderType {
	lower := strings.ToLower(strings.TrimSpace(raw))
	switch {
	case lower == "anthropic" || lower == "claude":
		return domain.ProviderAnthropic
	case lower == "openai" || lower == "chatgpt" || lower == "text-completion-openai":
		return domain.ProviderOpenAI
	case lower == "groq":
		return domain.ProviderGroq
	case lower == "openrouter":
		return domain.ProviderOpenRouter
	case lower == "ollama" || lower == "ollama_chat":
		return domain.ProviderOllama
	case lower == "gemini" || lower == "google" || lower == "google_ai" || lower == "google-ai" || lower == "generativelanguage":
		return domain.ProviderGemini
	default:
		return domain.ProviderType(lower)
	}
}

// IsKnownProviderAlias reports whether raw matches a known canonical provider or alias.
func IsKnownProviderAlias(raw string) bool {
	lower := strings.ToLower(strings.TrimSpace(raw))
	if lower == "" {
		return false
	}
	norm := NormalizeProvider(lower)
	for _, p := range domain.AllProviders() {
		if norm == p {
			return true
		}
	}
	return false
}

// ParseProviderModel parses a model string (e.g. "openai/gpt-4o-mini",
// "anthropic/claude-haiku-4-5-20251001", "groq/llama-3.1-8b-instant",
// or "openrouter/openai/gpt-4o-mini") into (ProviderType, bareModelName, canonicalGlobalModelID).
func ParseProviderModel(modelSpec string) (domain.ProviderType, string, string) {
	spec := strings.TrimSpace(modelSpec)
	if spec == "" {
		return "", "", ""
	}
	if idx := strings.IndexByte(spec, '/'); idx > 0 {
		rawProv := strings.TrimSpace(spec[:idx])
		bareModel := strings.TrimSpace(spec[idx+1:])
		prov := NormalizeProvider(rawProv)
		return prov, bareModel, fmt.Sprintf("%s/%s", prov, bareModel)
	}

	lower := strings.ToLower(spec)
	switch {
	case strings.HasPrefix(lower, "claude"):
		return domain.ProviderAnthropic, spec, fmt.Sprintf("%s/%s", domain.ProviderAnthropic, spec)
	case strings.HasPrefix(lower, "gpt-") || strings.HasPrefix(lower, "o1") || strings.HasPrefix(lower, "o3") || strings.HasPrefix(lower, "o4") || strings.HasPrefix(lower, "text-embedding-3") || strings.HasPrefix(lower, "omni-moderation"):
		return domain.ProviderOpenAI, spec, fmt.Sprintf("%s/%s", domain.ProviderOpenAI, spec)
	case strings.HasPrefix(lower, "gemini-"):
		return domain.ProviderGemini, spec, fmt.Sprintf("%s/%s", domain.ProviderGemini, spec)
	default:
		return "", spec, spec
	}
}

// ValidateStrictHTTPSURL verifies that a non-empty endpoint is HTTPS with a hostname
// and no embedded userinfo, query parameters, or fragment, returning the trimmed base URL.
func ValidateStrictHTTPSURL(raw, errPrefix string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	parsed, err := url.Parse(trimmed)
	if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", fmt.Errorf("%s requires an HTTPS URL without credentials, a query, or a fragment", errPrefix)
	}
	return strings.TrimRight(trimmed, "/"), nil
}

func validateAuthKeyRotation(authCfg AuthConfig) error {
	if endpoint, err := ValidateStrictHTTPSURL(ResolveEnvValue(authCfg.KeyRotationDeliveryURL), "key rotation delivery"); err != nil {
		return err
	} else if endpoint != "" && ResolveEnvValue(authCfg.KeyRotationDeliveryToken) == "" {
		return fmt.Errorf("auth.key_rotation_delivery_token is required when auth.key_rotation_delivery_url is configured")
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
			return fmt.Errorf("auth.key_rotation_sink.address is required for webhook driver")
		}
		if _, err := ValidateStrictHTTPSURL(addr, "key rotation sink webhook"); err != nil {
			return err
		}
		token := ResolveEnvValue(sink.Token)
		if token == "" {
			token = ResolveEnvValue(authCfg.KeyRotationDeliveryToken)
		}
		if token == "" {
			return fmt.Errorf("auth.key_rotation_sink.token is required for webhook driver")
		}
	case "vault_kv2":
		addr, err := ValidateStrictHTTPSURL(ResolveEnvValue(sink.Address), "key rotation Vault KV v2 sink")
		if err != nil {
			return err
		}
		if addr == "" {
			return fmt.Errorf("auth.key_rotation_sink.address is required for vault_kv2 driver")
		}
		if ResolveEnvValue(sink.Token) == "" {
			return fmt.Errorf("auth.key_rotation_sink.token is required for vault_kv2 driver")
		}
	}
	return nil
}
