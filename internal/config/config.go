package config

import (
	"bytes"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"strings"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/security/network"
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
	Database *LegacyDatabaseConfig `yaml:"database,omitempty" redact:"omit"`
	Redis    *LegacyRedisConfig    `yaml:"redis,omitempty" redact:"omit"`

	envErr error

	// storageRedisExplicit records that Redis was configured explicitly (YAML,
	// env, or legacy block) rather than inherited from Default(), so non-dev TLS
	// enforcement does not trip on the unused localhost default.
	storageRedisExplicit bool
}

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

func loadWithDefaultEnv(path, defaultEnv string, runValidate bool) (*Config, error) {
	cfg := Default()
	if path != "" {
		//nolint:gosec // Config file path is an explicit operator CLI/SDK input.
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
		redisURL := strings.TrimSpace(c.Redis.URL)
		addr := strings.TrimSpace(c.Redis.Addr)
		switch {
		case redisURL != "":
			c.Storage.RedisAddr = redisURL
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

// ValidateEgressProxyURL parses and validates an optional outbound HTTP/HTTPS egress proxy URL.
// An empty input returns (nil, nil) to indicate direct dialing without a proxy.
func ValidateEgressProxyURL(raw string) (*url.URL, error) {
	return network.ValidateEgressProxyURL(raw)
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
	return domain.NormalizeProvider(raw)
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
	if err != nil || parsed.Scheme != schemeHTTPS || parsed.Hostname() == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", fmt.Errorf("%s requires an HTTPS URL without credentials, a query, or a fragment", errPrefix)
	}
	return strings.TrimRight(trimmed, "/"), nil
}
