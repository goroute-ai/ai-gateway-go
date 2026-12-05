package guardrails_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/logger"
	"github.com/goroute-ai/ai-gateway-go/internal/server"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

type failingPingRepository struct {
	storage.Repository
	err error
}

func (r failingPingRepository) Ping(context.Context) error { return r.err }

func TestReadyzSanitizesStorageError(t *testing.T) {
	rawErr := errors.New(`dial tcp 10.0.1.42:5432: password authentication failed for user "prod_rw"`)
	cfg := config.Default()
	cfg.Server.Environment = "test"
	cfg.Auth.MasterAdminKey = "sk-gw-guardrails-readyz-test-admin"
	cfg.Auth.MasterEncryptionKey = strings.Repeat("8f7e6d5c", 8)
	gw, err := server.New(cfg, failingPingRepository{Repository: storage.NewMemoryRepository(), err: rawErr}, nil, nil)
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}

	logs := captureSlog(t)
	rec := httptest.NewRecorder()
	gw.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))

	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503, got %d: %s", rec.Code, rec.Body.String())
	}
	assertStaticReadinessBody(t, rec.Body.Bytes(), "storage_unavailable")
	for _, leak := range []string{"10.0.1.42", "5432", "prod_rw", "password authentication", "dial tcp"} {
		if strings.Contains(rec.Body.String(), leak) {
			t.Fatalf("public /readyz body leaked %q: %s", leak, rec.Body.String())
		}
	}
	if !strings.Contains(logs.String(), "Readiness check failed") || !strings.Contains(logs.String(), "component=storage") {
		t.Fatalf("expected scrubbed storage diagnostic in logs, got %q", logs.String())
	}
}

func TestReadyzSanitizesRedisError(t *testing.T) {
	cfg := config.Default()
	cfg.Server.Environment = "test"
	cfg.Auth.MasterAdminKey = "sk-gw-guardrails-readyz-test-admin"
	cfg.Auth.MasterEncryptionKey = strings.Repeat("8f7e6d5c", 8)
	redisFabric := storage.NewRedisFabric("127.0.0.1:1", "", 0)
	t.Cleanup(func() { _ = redisFabric.Client().Close() })
	gw, err := server.New(cfg, storage.NewMemoryRepository(), redisFabric, nil)
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}

	logs := captureSlog(t)
	rec := httptest.NewRecorder()
	gw.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))

	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503, got %d: %s", rec.Code, rec.Body.String())
	}
	assertStaticReadinessBody(t, rec.Body.Bytes(), "redis_unavailable")
	for _, leak := range []string{"127.0.0.1", "10.0.2.99", "6379", "dial tcp", "AUTH failed", "ERR"} {
		if strings.Contains(rec.Body.String(), leak) {
			t.Fatalf("public /readyz body leaked %q: %s", leak, rec.Body.String())
		}
	}
	if !strings.Contains(logs.String(), "Readiness check failed") || !strings.Contains(logs.String(), "component=redis") {
		t.Fatalf("expected scrubbed redis diagnostic in logs, got %q", logs.String())
	}
}

func captureSlog(t *testing.T) *bytes.Buffer {
	t.Helper()

	var logs bytes.Buffer
	previous := logger.Default()
	logger.SetGlobal(logger.New(logger.Config{
		Level:  "debug",
		Format: "text",
		Output: &logs,
	}))
	t.Cleanup(func() { logger.SetGlobal(previous) })
	return &logs
}

func assertStaticReadinessBody(t *testing.T, body []byte, want string) {
	t.Helper()

	var payload map[string]any
	if err := json.Unmarshal(body, &payload); err != nil {
		t.Fatalf("decode readiness body: %v (%s)", err, body)
	}
	if payload["status"] != "unready" {
		t.Fatalf("expected status=unready, got %v", payload["status"])
	}
	if payload["code"] != want || payload["error"] != want {
		t.Fatalf("expected static code/error %q, got %v / %v", want, payload["code"], payload["error"])
	}
}
