package config

import (
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/security/network"
)

const (
	// MCPScopedResourcePolicyDenyUnlessWildcard denies scoped MCP resources/prompts/completions unless effective MCP tool policy is unrestricted or server-wildcard.
	MCPScopedResourcePolicyDenyUnlessWildcard = "deny_unless_wildcard"
	// MCPScopedResourcePolicyAllowServerScoped permits scoped MCP resources/prompts/completions for any caller authorized on the MCP server (one-release rollback mode).
	MCPScopedResourcePolicyAllowServerScoped = "allow_server_scoped"

	schemeHTTP  = "http"
	schemeHTTPS = "https"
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
type OutboundSSRFConfig = network.OutboundSSRFConfig

// InboundCallerConfig defines ingress network policies for incoming requests.
type InboundCallerConfig struct {
	ExposeOnPublicInternet bool     `yaml:"expose_on_public_internet"`
	AllowedClientCIDRs     []string `yaml:"allowed_client_cidrs"`
	TrustedProxyCIDRs      []string `yaml:"trusted_proxy_cidrs"`
}

// LogConfig defines parameters for structured application and access logging.
type LogConfig struct {
	Level     string `yaml:"level"`      // "debug", "info", "warn", "error"
	Format    string `yaml:"format"`     // "text" (human readable) or "json" (cloud-native structured)
	AddSource bool   `yaml:"add_source"` // include file:line source location in log entries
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
	Config     map[string]any `yaml:"config,omitempty" json:"config,omitempty" redact:"omit"`
	Secrets    map[string]any `yaml:"secrets,omitempty" json:"secrets,omitempty" redact:"omit"`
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

// BatchConfig configures durable leased asynchronous batch workers.
type BatchConfig struct {
	DurableWorkers                bool          `yaml:"durable_workers"`
	WorkerCount                   int           `yaml:"worker_count"`
	MaxConcurrentPerOrg           int           `yaml:"max_concurrent_per_org"`
	LeaseDuration                 time.Duration `yaml:"lease_duration"`
	MaxOutputBytes                int64         `yaml:"max_output_bytes"`
	AllowLocalStorageMultiReplica bool          `yaml:"allow_local_storage_multi_replica"`
}
