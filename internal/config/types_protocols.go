package config

import "time"

// MCPConfig defines parameters for Model Context Protocol across all UI-selectable releases.
type MCPConfig struct {
	Enabled                   bool          `yaml:"enabled"`
	DefaultProtocolVersion    string        `yaml:"default_protocol_version"`         // default "2026-07-28"
	StrictSchemaValidation    bool          `yaml:"strict_schema_validation"`         // validate incoming JSON-RPC payloads against active schema.yaml
	AllowStdioServers         bool          `yaml:"allow_stdio_servers"`              // default false; stdio disabled unless explicitly enabled
	EnableSessionCompat2025   bool          `yaml:"enable_session_compat_2025"`       // enables stateful Streamable HTTP upstream sessions (2025-*)
	SessionTTL2025            time.Duration `yaml:"session_ttl_2025"`                 // session TTL for stateful Streamable HTTP (default 15m)
	CacheKeySecret            string        `yaml:"cache_key_secret" redact:"secret"` // for HMAC-SHA256 cache keys (defaults to HKDF-SHA256 derived from Auth.MasterEncryptionKey)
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
	TrustedCardJWKS           map[string]string `yaml:"trusted_card_jwks" redact:"url"`       // upstream agent slug -> jwks URL
}
