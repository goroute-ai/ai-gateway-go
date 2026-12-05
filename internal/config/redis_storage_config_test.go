package config_test

import (
	"strings"
	"testing"

	"github.com/goroute-ai/ai-gateway-go/internal/config"
)

func TestProductionRedisRequiresTLS(t *testing.T) {
	cfg := productionConfig(t)
	cfg.Storage.RedisAddr = "redis.internal:6379"
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected plaintext bare Redis address to be rejected in production")
	}

	cfg = productionConfig(t)
	cfg.Storage.RedisAddr = "rediss://redis.internal:6379"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("expected rediss:// to satisfy production Redis TLS: %v", err)
	}

	cfg = productionConfig(t)
	cfg.Storage.RedisAddr = "redis.internal:6379"
	cfg.Storage.RedisTLS.Enabled = true
	if err := cfg.Validate(); err != nil {
		t.Fatalf("expected storage.redis_tls.enabled to satisfy production Redis TLS: %v", err)
	}

	cfg = productionConfig(t)
	cfg.Storage.RedisAddr = "redis://redis.internal:6379"
	cfg.Storage.AllowInsecureRedisTLS = true
	if err := cfg.Validate(); err != nil {
		t.Fatalf("expected storage.allow_insecure_redis_tls to permit plaintext Redis: %v", err)
	}
}

func TestProductionDedicatedCacheRedisRequiresTLS(t *testing.T) {
	cfg := productionConfig(t)
	cfg.Cache.Enabled = true
	cfg.Cache.Type = config.CacheTypeRedis
	cfg.Cache.RedisAddr = "cache-redis.internal:6379"
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected plaintext dedicated cache Redis address to be rejected in production")
	}

	cfg = productionConfig(t)
	cfg.Cache.Enabled = true
	cfg.Cache.Type = config.CacheTypeRedis
	cfg.Cache.RedisAddr = "redis://default:cache-secret-pw@cache-redis.internal:6379/0"
	err := cfg.Validate()
	if err == nil {
		t.Fatal("expected plaintext redis:// dedicated cache address to be rejected in production")
	}
	if strings.Contains(err.Error(), "cache-secret-pw") {
		t.Fatalf("cache Redis validation error leaked credentials: %v", err)
	}

	cfg = productionConfig(t)
	cfg.Cache.Enabled = true
	cfg.Cache.Type = config.CacheTypeRedis
	cfg.Cache.RedisAddr = "rediss://cache-redis.internal:6379"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("expected rediss:// dedicated cache Redis to satisfy production TLS: %v", err)
	}

	cfg = productionConfig(t)
	cfg.Cache.Enabled = true
	cfg.Cache.Type = config.CacheTypeRedis
	cfg.Cache.RedisAddr = "cache-redis.internal:6379"
	cfg.Cache.RedisTLS = true
	if err := cfg.Validate(); err != nil {
		t.Fatalf("expected cache.redis_tls=true to satisfy production TLS: %v", err)
	}

	cfg = productionConfig(t)
	cfg.Cache.Enabled = true
	cfg.Cache.Type = config.CacheTypeRedis
	cfg.Cache.RedisAddr = "cache-redis.internal:6379"
	cfg.Cache.AllowInsecureRedisTLS = true
	if err := cfg.Validate(); err != nil {
		t.Fatalf("expected cache.allow_insecure_redis_tls=true opt-out to succeed: %v", err)
	}
}

func TestRedisTLSClientCertificatePair(t *testing.T) {
	cfg := productionConfig(t)
	cfg.Storage.RedisAddr = "rediss://redis.internal:6379"
	cfg.Storage.RedisTLS.CertFile = "/tmp/client.crt"
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected incomplete Redis client certificate pair to be rejected")
	}
}

func TestAutoMigrateDefaults(t *testing.T) {
	dev := config.Default()
	dev.Server.Environment = "development"
	if !dev.AutoMigrateEnabled() {
		t.Fatal("expected auto-migrate to default true in development")
	}

	prod := config.Default()
	prod.Server.Environment = "production"
	if prod.AutoMigrateEnabled() {
		t.Fatal("expected auto-migrate to default false in production")
	}

	enabled := true
	prod.Storage.AutoMigrate = &enabled
	if !prod.AutoMigrateEnabled() {
		t.Fatal("expected explicit storage.auto_migrate=true to enable startup migrations")
	}

	disabled := false
	dev.Storage.AutoMigrate = &disabled
	if dev.AutoMigrateEnabled() {
		t.Fatal("expected explicit storage.auto_migrate=false to disable startup migrations")
	}
}
