package server

import (
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

func TestServerNew_RejectsNilDependencies(t *testing.T) {
	t.Run("nil_config", func(t *testing.T) {
		_, err := New(nil, storage.NewMemoryRepository(), nil, nil)
		if err == nil || !strings.Contains(err.Error(), "config is required") {
			t.Fatalf("expected nil config error, got %v", err)
		}
	})

	t.Run("nil_repository", func(t *testing.T) {
		_, err := New(defaultTestConfig(), nil, nil, nil)
		if err == nil || !strings.Contains(err.Error(), "repository is required") {
			t.Fatalf("expected nil repository error, got %v", err)
		}
	})
}

func TestServerNew_CacheRedisTLSFailClosed(t *testing.T) {
	primary := storage.NewRedisFabric("127.0.0.1:6379", "", 0)
	t.Cleanup(func() { _ = primary.Close() })

	t.Run("invalid_tls_ca_file_fails_server_new", func(t *testing.T) {
		cfg := defaultTestConfig()
		cfg.Server.Environment = "test"
		cfg.Cache.RedisAddr = "127.0.0.1:6380"
		cfg.Cache.RedisTLSCAFile = "/nonexistent/goroute-test-ca.pem"

		_, err := New(cfg, storage.NewMemoryRepository(), primary, nil)
		if err == nil || !strings.Contains(err.Error(), "build dedicated cache redis tls config") {
			t.Fatalf("expected dedicated cache Redis TLS error instead of fallback, got %v", err)
		}
	})

	t.Run("buildCacheRedisFabric_invalid_options_fails_closed", func(t *testing.T) {
		active, owned, err := buildCacheRedisFabric(config.CacheConfig{
			RedisAddr: "rediss://[::1:bad",
		}, primary)
		if err == nil || !strings.Contains(err.Error(), "parse dedicated cache redis options") {
			t.Fatalf("expected parse dedicated cache redis options error, got active=%v owned=%v err=%v", active, owned, err)
		}
		if active != nil || owned != nil {
			t.Fatalf("expected nil fabrics on error, got active=%v owned=%v", active, owned)
		}
	})

	t.Run("buildCacheRedisFabric_no_dedicated_addr_uses_primary", func(t *testing.T) {
		active, owned, err := buildCacheRedisFabric(config.CacheConfig{}, primary)
		if err != nil {
			t.Fatalf("buildCacheRedisFabric: %v", err)
		}
		if active != primary || owned != nil {
			t.Fatalf("expected active==primary and owned==nil, got active=%v owned=%v", active, owned)
		}
	})
}

func TestServerNew_PartialInitCleanupClosesOwnedResources(t *testing.T) {
	// Warm up runtime state before capturing baseline goroutine count.
	runtime.GC()
	time.Sleep(20 * time.Millisecond)
	baseGoroutines := runtime.NumGoroutine()

	const attempts = 5
	for range attempts {
		cfg := defaultTestConfig()
		cfg.Server.Environment = "test"
		// Forces buildCacheRedisFabric to allocate a dedicated ownedCacheRedis client.
		cfg.Cache.RedisAddr = "127.0.0.1:1"
		// Fails AFTER ownedCacheRedis and lifecycleCtx have been created.
		cfg.Auth.ExternalAuthorizer.Enabled = true
		cfg.Auth.ExternalAuthorizer.Mode = "invalid-mode"
		cfg.Auth.ExternalAuthorizer.URL = ""

		srv, err := New(cfg, storage.NewMemoryRepository(), nil, nil)
		if err == nil {
			_ = srv.Shutdown(t.Context())
			t.Fatalf("expected server.New to fail on invalid external authorizer config")
		}
		if !strings.Contains(err.Error(), "initialize external authorizer") {
			t.Fatalf("expected external authorizer error, got %v", err)
		}
	}

	// Give any closing background goroutines a short window to exit cleanly.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		runtime.GC()
		runtime.Gosched()
		if runtime.NumGoroutine() <= baseGoroutines+4 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("goroutine count grew after failed server.New attempts: before=%d after=%d", baseGoroutines, runtime.NumGoroutine())
}
