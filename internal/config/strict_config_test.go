package config_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/goroute-ai/ai-gateway-go/internal/config"
)

func writeConfigFile(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	return path
}

func productionConfig(t *testing.T) *config.Config {
	t.Helper()
	cfg := config.Default()
	cfg.Server.Environment = "production"
	cfg.Storage.Mode = "memory"
	cfg.Storage.AllowUnsafeMemoryInProduction = true
	cfg.Auth.MasterAdminKey = strings.Repeat("Aa1!", 8)
	cfg.Auth.MasterEncryptionKey = strings.Repeat("Bb2@", 8)
	cfg.Auth.SessionSecret = strings.Repeat("Cc3#", 8)
	return cfg
}

func TestLoadRejectsUnknownYAMLFields(t *testing.T) {
	path := writeConfigFile(t, `
server:
  environment: development
auth:
  typo_field: true
`)
	_, err := config.Load(path)
	if err == nil {
		t.Fatal("expected strict YAML decoding to reject unknown auth.typo_field")
	}
	if !strings.Contains(err.Error(), "typo_field") {
		t.Fatalf("expected error to name the unknown field, got %v", err)
	}
}

func TestLoadRejectsMalformedEnvOverrides(t *testing.T) {
	t.Setenv("GATEWAY_PORT", "abc")
	_, err := config.Load("")
	if err == nil {
		t.Fatal("expected malformed GATEWAY_PORT to fail config.Load")
	}
	if !strings.Contains(err.Error(), "GATEWAY_PORT") {
		t.Fatalf("expected error to name GATEWAY_PORT, got %v", err)
	}

	t.Setenv("GATEWAY_PORT", "8080")
	t.Setenv("GATEWAY_ENABLE_HSTS", "sometimes")
	if _, err := config.Load(""); err == nil {
		t.Fatal("expected malformed GATEWAY_ENABLE_HSTS to fail config.Load")
	}
}

func TestValidateRejectsInvalidAdminStrictJSON(t *testing.T) {
	cfg := config.Default()
	cfg.Server.Environment = "test"
	cfg.Server.AdminStrictJSON = "strict"
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected invalid server.admin_strict_json to be rejected")
	}
}

func TestLoadPreservesLegacySDKDatabaseAndRedisBlocks(t *testing.T) {
	setExtTestBootstrapEnv(t)
	path := writeConfigFile(t, `
server:
  environment: development
database:
  url: "postgres://legacy:legacy@localhost:5432/legacy?sslmode=disable"
redis:
  addr: "localhost:6380"
`)
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatalf("legacy top-level database/redis blocks should parse: %v", err)
	}
	if cfg.Storage.Mode != "postgres" {
		t.Fatalf("expected legacy database block to select postgres mode, got %q", cfg.Storage.Mode)
	}
	if !strings.Contains(cfg.Storage.PostgresDSN, "legacy") {
		t.Fatalf("expected legacy database DSN to map into storage.postgres_dsn, got %q", cfg.Storage.PostgresDSN)
	}
	if cfg.Storage.RedisAddr != "localhost:6380" {
		t.Fatalf("expected legacy redis.addr to map into storage.redis_addr, got %q", cfg.Storage.RedisAddr)
	}
}

func TestProductionRejectsPlaintextOIDCEndpoints(t *testing.T) {
	cases := []struct {
		name string
		wrap func(*config.Config)
	}{
		{
			name: "oidc issuer",
			wrap: func(cfg *config.Config) {
				cfg.Auth.OIDCIssuers = []config.OIDCIssuerConfig{{
					Issuer:   "http://idp.example.com",
					Audience: "gateway",
				}}
			},
		},
		{
			name: "jwks url",
			wrap: func(cfg *config.Config) {
				cfg.Auth.OIDCJWKSURL = "http://idp.example.com/jwks"
				cfg.Auth.JWTIssuer = "https://idp.example.com"
				cfg.Auth.JWTAudience = "gateway"
			},
		},
		{
			name: "siem webhook",
			wrap: func(cfg *config.Config) {
				cfg.Audit.SIEMWebhook.Enabled = true
				cfg.Audit.SIEMWebhook.URL = "http://siem.example.com/events"
			},
		},
		{
			name: "soft budget webhook",
			wrap: func(cfg *config.Config) {
				cfg.FinOps.SoftBudgetWebhookURL = "http://hooks.example.com/budget"
			},
		},
		{
			name: "trusted card jwks",
			wrap: func(cfg *config.Config) {
				cfg.A2A.TrustedCardJWKS = map[string]string{"agent": "http://idp.example.com/jwks"}
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := productionConfig(t)
			tc.wrap(cfg)
			if err := cfg.Validate(); err == nil {
				t.Fatalf("expected plaintext endpoint %q to be rejected in production", tc.name)
			}
		})
	}
}

func TestProductionRejectsWeakDefaultVirtualKey(t *testing.T) {
	cfg := productionConfig(t)
	cfg.Auth.DefaultVirtualKey = "short"
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected short auth.default_virtual_key to be rejected in production")
	}

	cfg = productionConfig(t)
	cfg.Auth.DefaultVirtualKey = strings.Repeat("a", 40)
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected low-entropy auth.default_virtual_key to be rejected in production")
	}

	cfg = productionConfig(t)
	cfg.Auth.DefaultVirtualKey = "sk-dev-changeme-default-virtual-key-000000"
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected placeholder auth.default_virtual_key to be rejected in production")
	}
}

func TestProductionRejectsDuplicateBootstrapSecrets(t *testing.T) {
	cfg := productionConfig(t)
	shared := "same-bootstrap-secret-3f7c1d9a2b6e4f8c"
	cfg.Auth.MasterAdminKey = shared
	cfg.Auth.MasterEncryptionKey = shared
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected duplicated bootstrap secrets to be rejected in production")
	}
}
