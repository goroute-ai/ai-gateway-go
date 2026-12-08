package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

func TestRunMigrationsOnlyErrors(t *testing.T) {
	t.Run("empty dsn", func(t *testing.T) {
		err := runMigrationsOnly(context.Background(), "", "migrations", storage.PostgresPoolOptions{})
		if err == nil {
			t.Fatal("expected error for empty DSN, got nil")
		}
		if !strings.Contains(err.Error(), "postgres DSN is required") {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("unreachable postgres", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		defer cancel()

		err := runMigrationsOnly(ctx, "postgres://gateway:gateway@127.0.0.1:1/aigateway?sslmode=disable", "migrations", storage.PostgresPoolOptions{})
		if err == nil {
			t.Fatal("expected error for unreachable PostgreSQL, got nil")
		}
	})
}

func TestPostgresPoolOptions_RDSIAM(t *testing.T) {
	cfg := config.Default()
	cfg.Auth.AllowAmbientCloudIAM = true
	cfg.Storage.RDSIAM = config.RDSIAMConfig{
		Enabled: true,
		Region:  "us-west-2",
		RoleARN: "arn:aws:iam::123456789012:role/gw-db",
	}
	opts, err := postgresPoolOptions(cfg)
	if err != nil {
		t.Fatalf("postgresPoolOptions: %v", err)
	}
	if opts.RDSIAM == nil || !opts.RDSIAM.Enabled || !opts.RDSIAM.AllowAmbientCloudIAM || opts.RDSIAM.Region != "us-west-2" {
		t.Fatalf("unexpected RDSIAM options: %+v", opts.RDSIAM)
	}
}

func TestStorageRedisOptionsParsesRedissURL(t *testing.T) {
	cfg := config.Default()
	cfg.Storage.RedisAddr = "rediss://redis-user:redis-pass@redis.example.com:6380/2"

	opts, err := storageRedisOptions(cfg)
	if err != nil {
		t.Fatalf("storageRedisOptions: %v", err)
	}
	if len(opts.Addrs) != 1 || opts.Addrs[0] != "redis.example.com:6380" {
		t.Fatalf("unexpected addrs: %v", opts.Addrs)
	}
	if opts.Username != "redis-user" || opts.Password != "redis-pass" || opts.DB != 2 {
		t.Fatalf("unexpected credentials/db: %+v", opts)
	}
	if opts.TLSConfig == nil {
		t.Fatal("expected rediss:// to produce a TLS config")
	}
}

func TestStorageRedisOptionsPlainRedis(t *testing.T) {
	cfg := config.Default()
	cfg.Storage.RedisAddr = "redis.example.com:6379"

	opts, err := storageRedisOptions(cfg)
	if err != nil {
		t.Fatalf("storageRedisOptions: %v", err)
	}
	if opts.TLSConfig != nil {
		t.Fatal("expected plain redis:// without storage.redis_tls.enabled to have no TLS config")
	}
}

func TestValidateMigratePostgresConfig(t *testing.T) {
	t.Setenv("PGSSLMODE", "")
	t.Setenv("PGSSLROOTCERT", "")

	tests := []struct {
		name    string
		build   func() *config.Config
		wantErr string
	}{
		{
			name:    "nil config",
			build:   func() *config.Config { return nil },
			wantErr: "configuration is required",
		},
		{
			name: "memory mode rejected",
			build: func() *config.Config {
				cfg := config.Default()
				cfg.Storage.Mode = "memory"
				return cfg
			},
			wantErr: "storage.mode=postgres",
		},
		{
			name: "non-dev insecure sslmode rejected",
			build: func() *config.Config {
				cfg := config.Default()
				cfg.Server.Environment = "production"
				cfg.Storage.Mode = "postgres"
				cfg.Storage.PostgresDSN = "postgres://gateway:gateway@db.example.com:5432/aigateway?sslmode=disable"
				return cfg
			},
			wantErr: "verified PostgreSQL TLS",
		},
		{
			name: "non-dev missing sslrootcert file rejected by pgx parser",
			build: func() *config.Config {
				cfg := config.Default()
				cfg.Server.Environment = "production"
				cfg.Storage.Mode = "postgres"
				cfg.Storage.PostgresDSN = "postgres://gateway:gateway@db.example.com:5432/aigateway?sslmode=verify-full&sslrootcert=/nonexistent/goroute-ca.pem"
				return cfg
			},
			wantErr: "invalid storage.postgres_dsn",
		},
		{
			name: "non-dev verified TLS accepted",
			build: func() *config.Config {
				cfg := config.Default()
				cfg.Server.Environment = "production"
				cfg.Storage.Mode = "postgres"
				cfg.Storage.PostgresDSN = "postgres://gateway:gateway@db.example.com:5432/aigateway?sslmode=verify-full"
				return cfg
			},
		},
		{
			name: "non-dev explicit insecure TLS override accepted",
			build: func() *config.Config {
				cfg := config.Default()
				cfg.Server.Environment = "production"
				cfg.Storage.Mode = "postgres"
				cfg.Storage.PostgresDSN = "postgres://gateway:gateway@db.example.com:5432/aigateway?sslmode=disable"
				cfg.Storage.AllowInsecurePostgresTLS = true
				return cfg
			},
		},
		{
			name: "development insecure sslmode accepted",
			build: func() *config.Config {
				cfg := config.Default()
				cfg.Server.Environment = "development"
				cfg.Storage.Mode = "postgres"
				cfg.Storage.PostgresDSN = "postgres://gateway:gateway@127.0.0.1:5432/aigateway?sslmode=disable"
				return cfg
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := validateMigratePostgresConfig(tc.build())
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("expected nil error, got %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("expected error containing %q, got %v", tc.wantErr, err)
			}
		})
	}
}

func TestRunMigrateCommand_FlagsAndTLSValidation(t *testing.T) {
	t.Run("unknown flag returns exit 2", func(t *testing.T) {
		if code := runMigrateCommand([]string{"-does-not-exist"}); code != 2 {
			t.Fatalf("expected exit code 2 for unknown flag, got %d", code)
		}
	})

	t.Run("adopt-baseline flag parses cleanly and rejects memory mode", func(t *testing.T) {
		cfgPath := filepath.Join(t.TempDir(), "dev-memory.yaml")
		cfgYAML := "server:\n  environment: development\nstorage:\n  mode: memory\n"
		if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
			t.Fatalf("write temp config: %v", err)
		}
		if code := runMigrateCommand([]string{"-config", cfgPath, "-dry-run", "-adopt-baseline"}); code != 1 {
			t.Fatalf("expected exit code 1 (flag parsed, memory storage rejected), got %d", code)
		}
	})

	t.Run("production insecure postgres dsn rejected", func(t *testing.T) {
		cfgPath := filepath.Join(t.TempDir(), "prod-insecure.yaml")
		cfgYAML := "server:\n  environment: production\nstorage:\n  mode: postgres\n  postgres_dsn: postgres://gateway:gateway@127.0.0.1:1/aigateway?sslmode=disable\n"
		if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
			t.Fatalf("write temp config: %v", err)
		}
		if code := runMigrateCommand([]string{"-config", cfgPath, "-adopt-baseline"}); code != 1 {
			t.Fatalf("expected exit code 1 for non-dev insecure postgres DSN, got %d", code)
		}
	})
}
