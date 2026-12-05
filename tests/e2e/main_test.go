package e2e_test

import (
	"context"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/storage"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	// Default endpoints exposed by deployments/docker-compose.test.yml.
	defaultLivePostgresDSN = "postgres://gateway:gateway@localhost:15432/aigateway_test?sslmode=disable"
	defaultLiveRedisAddr   = "localhost:16379"
)

var (
	e2eMigrationsMu      sync.Mutex
	e2eMigrationsApplied bool
)

// liveE2EPostgresDSN returns the configured PostgreSQL DSN or falls back to
// the isolated Docker Compose test instance on localhost:15432.
func liveE2EPostgresDSN() string {
	return getEnvOrDefault("GATEWAY_POSTGRES_DSN", defaultLivePostgresDSN)
}

// liveE2ERedisAddr returns the configured Redis address (preferring
// GATEWAY_TEST_REDIS_ADDR, then GATEWAY_REDIS_ADDR) or falls back to
// localhost:16379.
func liveE2ERedisAddr() string {
	if addr := strings.TrimSpace(os.Getenv("GATEWAY_TEST_REDIS_ADDR")); addr != "" {
		return addr
	}
	return getEnvOrDefault("GATEWAY_REDIS_ADDR", defaultLiveRedisAddr)
}

// requireLiveDeps reports whether strict live-dependency mode is enabled.
func requireLiveDeps() bool {
	return os.Getenv("GATEWAY_REQUIRE_LIVE_DEPS") == "1"
}

// requireOrSkipLiveDep fails the test when GATEWAY_REQUIRE_LIVE_DEPS=1 is set
// and skips it cleanly otherwise.
func requireOrSkipLiveDep(t *testing.T, dep string, err error) {
	t.Helper()
	if requireLiveDeps() {
		t.Fatalf("GATEWAY_REQUIRE_LIVE_DEPS=1 set, cannot reach %s: %v", dep, err)
	}
	t.Skipf("skipping live test: cannot reach %s: %v", dep, err)
}

// ensureE2EMigrations applies PostgreSQL migrations at most once per test
// binary invocation.
func ensureE2EMigrations(ctx context.Context, pool *pgxpool.Pool) error {
	e2eMigrationsMu.Lock()
	defer e2eMigrationsMu.Unlock()
	if e2eMigrationsApplied {
		return nil
	}
	if err := storage.RunMigrationsDir(ctx, pool, "../../migrations"); err != nil {
		return err
	}
	e2eMigrationsApplied = true
	return nil
}

// bootstrapStrictLiveDeps verifies PostgreSQL and Redis readiness with a
// bounded retry window and runs schema migrations once before executing E2E
// tests under GATEWAY_REQUIRE_LIVE_DEPS=1.
func bootstrapStrictLiveDeps() error {
	ctx := context.Background()
	pgDSN := liveE2EPostgresDSN()
	redisAddr := liveE2ERedisAddr()
	redisPass := strings.TrimSpace(os.Getenv("GATEWAY_REDIS_PASS"))

	deadline := time.Now().Add(5 * time.Second)

	var pool *pgxpool.Pool
	var pgErr error
	for {
		attemptCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		pool, pgErr = storage.NewPostgresPool(attemptCtx, pgDSN)
		cancel()
		if pgErr == nil {
			break
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("PostgreSQL unavailable: %w", pgErr)
		}
		time.Sleep(250 * time.Millisecond)
	}
	defer pool.Close()

	if err := ensureE2EMigrations(ctx, pool); err != nil {
		return fmt.Errorf("apply E2E migrations: %w", err)
	}

	var redisErr error
	for {
		fabric := storage.NewRedisFabric(redisAddr, redisPass, 0)
		attemptCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		redisErr = fabric.Ping(attemptCtx)
		cancel()
		if fabric.Client() != nil {
			_ = fabric.Client().Close()
		}
		if redisErr == nil {
			break
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("Redis unavailable at %s: %w", redisAddr, redisErr)
		}
		time.Sleep(250 * time.Millisecond)
	}

	return nil
}

// TestMain enforces bounded live-dependency preflight when
// GATEWAY_REQUIRE_LIVE_DEPS=1 is set while leaving hermetic bare `go test`
// runs unaffected when live dependencies are not required.
func TestMain(m *testing.M) {
	if requireLiveDeps() {
		if err := bootstrapStrictLiveDeps(); err != nil {
			fmt.Fprintf(os.Stderr, "GATEWAY_REQUIRE_LIVE_DEPS=1 set, live dependency preflight failed: %v\n", err)
			fmt.Fprintln(os.Stderr, "Hint: run 'make test-e2e-strict' (auto-provisions Docker Postgres/Redis) or 'make test-live-up' first.")
			os.Exit(1)
		}
	}
	os.Exit(m.Run())
}
