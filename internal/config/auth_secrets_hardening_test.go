package config_test

import (
	"strings"
	"testing"

	"github.com/goroute-ai/ai-gateway-go/internal/config"
)

func TestDefaultAuthSecretsAndBannedMasterKeys(t *testing.T) {
	def := config.Default()
	if def.Storage.PostgresDSN != "" {
		t.Fatalf("expected empty default PostgresDSN, got %q", def.Storage.PostgresDSN)
	}
	if def.Auth.MasterAdminKey != "" {
		t.Fatalf("expected empty default MasterAdminKey, got non-empty")
	}
	if def.Auth.MasterEncryptionKey != "" {
		t.Fatalf("expected empty default MasterEncryptionKey, got non-empty")
	}
	if def.Discovery.AutoApprove {
		t.Fatal("expected default discovery.auto_approve=false")
	}
	if def.Security.Vault.AllowLegacyAADFallbackEnabled() {
		t.Fatal("expected default security.vault.allow_legacy_aad_fallback=false")
	}

	legacyAdmin := "sk-gw-master-admin-default-" + "key-change-me"
	legacyEnc := strings.Repeat("0123456789abcdef", 4)

	for _, env := range []string{"development", "test", "staging", "production"} {
		t.Run("rejects_legacy_admin_key_"+env, func(t *testing.T) {
			cfg := devConfig(env)
			cfg.Storage.AllowUnsafeMemoryInProduction = true
			cfg.Auth.MasterAdminKey = legacyAdmin
			if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "auth.master_admin_key") {
				t.Fatalf("expected legacy admin key rejection in %q, got %v", env, err)
			}
		})
		t.Run("rejects_legacy_encryption_key_"+env, func(t *testing.T) {
			cfg := devConfig(env)
			cfg.Storage.AllowUnsafeMemoryInProduction = true
			cfg.Auth.MasterEncryptionKey = legacyEnc
			if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "auth.master_encryption_key") {
				t.Fatalf("expected legacy encryption key rejection in %q, got %v", env, err)
			}
		})
	}

	t.Run("mcp_cache_key_secret_does_not_copy_master_encryption_key", func(t *testing.T) {
		cfg := devConfig("development")
		cfg.MCP.CacheKeySecret = ""
		if err := cfg.Validate(); err != nil {
			t.Fatalf("Validate: %v", err)
		}
		if cfg.MCP.CacheKeySecret != "" {
			t.Fatalf("expected MCP.CacheKeySecret to remain empty rather than copying MasterEncryptionKey")
		}
	})

	t.Run("redis_tls_error_sanitizes_embedded_credentials", func(t *testing.T) {
		cfg := productionConfig(t)
		cfg.Storage.RedisAddr = "redis://default:super-secret-redis-pw@redis.internal:6379/0"
		err := cfg.Validate()
		if err == nil {
			t.Fatal("expected plaintext redis:// to fail in production")
		}
		if strings.Contains(err.Error(), "super-secret-redis-pw") {
			t.Fatalf("Redis validation error leaked password: %v", err)
		}
	})

	t.Run("production_rejects_weak_or_placeholder_master_and_session_secrets", func(t *testing.T) {
		cases := []struct {
			name   string
			mutate func(cfg *config.Config)
			want   string
		}{
			{
				name: "placeholder_master_admin_key",
				mutate: func(cfg *config.Config) {
					cfg.Auth.MasterAdminKey = "sk-gw-changeme-production-admin-key-1234"
				},
				want: "auth.master_admin_key",
			},
			{
				name: "all_same_char_master_encryption_key",
				mutate: func(cfg *config.Config) {
					cfg.Auth.MasterEncryptionKey = strings.Repeat("a", 64)
				},
				want: "auth.master_encryption_key",
			},
			{
				name: "placeholder_session_secret",
				mutate: func(cfg *config.Config) {
					cfg.Auth.SessionSecret = "placeholder-session-secret-0123456789"
				},
				want: "auth.session_secret",
			},
			{
				name: "all_same_char_session_secret",
				mutate: func(cfg *config.Config) {
					cfg.Auth.SessionSecret = strings.Repeat("z", 40)
				},
				want: "auth.session_secret",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				cfg := productionConfig(t)
				tc.mutate(cfg)
				err := cfg.Validate()
				if err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("expected error mentioning %q, got %v", tc.want, err)
				}
			})
		}
	})

	t.Run("cache_custom_tls_validates_cert_key_pair_and_satisfies_tls_requirement", func(t *testing.T) {
		cfg := productionConfig(t)
		cfg.Cache.Enabled = true
		cfg.Cache.Type = config.CacheTypeRedis
		cfg.Cache.RedisAddr = "cache-redis.internal:6379"
		cfg.Cache.RedisTLSCertFile = "/tmp/nonexistent-cert.pem"
		if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "cache.redis_tls_cert_file and cache.redis_tls_key_file") {
			t.Fatalf("expected paired cert/key error, got %v", err)
		}

		cfg.Cache.RedisTLSCertFile = ""
		cfg.Cache.RedisTLSCAFile = "/tmp/definitely-missing-ca-file.pem"
		if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "cache.redis_tls_ca_file") {
			t.Fatalf("expected unreadable CA error, got %v", err)
		}
	})
}
