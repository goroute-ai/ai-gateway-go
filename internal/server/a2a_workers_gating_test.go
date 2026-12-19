package server

import (
	"context"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/logger"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type a2aGatingLogRecord struct {
	level slog.Level
	msg   string
}

type a2aGatingLogCapture struct {
	mu      sync.Mutex
	records []a2aGatingLogRecord
}

func (c *a2aGatingLogCapture) Enabled(context.Context, slog.Level) bool { return true }

func (c *a2aGatingLogCapture) Handle(_ context.Context, r slog.Record) error {
	c.mu.Lock()
	c.records = append(c.records, a2aGatingLogRecord{level: r.Level, msg: r.Message})
	c.mu.Unlock()
	return nil
}

func (c *a2aGatingLogCapture) WithAttrs([]slog.Attr) slog.Handler { return c }

func (c *a2aGatingLogCapture) WithGroup(string) slog.Handler { return c }

func (c *a2aGatingLogCapture) snapshot() []a2aGatingLogRecord {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]a2aGatingLogRecord, len(c.records))
	copy(out, c.records)
	return out
}

func TestServerA2AWorkersGatedWithoutRedis(t *testing.T) {
	orig := logger.L()
	t.Cleanup(func() { logger.SetGlobal(orig) })

	capHandler := &a2aGatingLogCapture{}
	logger.SetGlobal(logger.NewWithHandler(capHandler))

	cfg := defaultTestConfig()
	cfg.A2A.Enabled = true
	cfg.A2A.StreamPublishInterval = 15 * time.Millisecond
	cfg.Server.PublicBaseURL = "http://127.0.0.1:8080"

	repo := storage.NewMemoryRepository()
	srv, err := New(cfg, repo, nil, nil)
	require.NoError(t, err)
	defer func() { _ = srv.Shutdown(context.Background()) }()

	assert.Nil(t, srv.a2aPublisher, "a2aPublisher must not be constructed when Redis is absent")
	assert.NotNil(t, srv.a2aOutboxWorker, "a2aOutboxWorker should be constructed when A2A is enabled")

	srv.StartWorkers(t.Context())

	time.Sleep(150 * time.Millisecond)

	for _, rec := range capHandler.snapshot() {
		assert.NotContains(t, rec.msg, "A2A stream publication failed", "must not spam Redis stream publisher warnings")
		assert.Less(t, rec.level, slog.LevelWarn, "unexpected warning/error log without Redis: %q", rec.msg)
	}
}

func TestServerA2AWorkersGatedWhenA2ADisabled(t *testing.T) {
	orig := logger.L()
	t.Cleanup(func() { logger.SetGlobal(orig) })

	capHandler := &a2aGatingLogCapture{}
	logger.SetGlobal(logger.NewWithHandler(capHandler))

	cfg := defaultTestConfig()
	cfg.A2A.Enabled = false
	cfg.Server.PublicBaseURL = ""
	cfg.Server.AllowedHosts = nil

	repo := storage.NewMemoryRepository()
	srv, err := New(cfg, repo, nil, nil)
	require.NoError(t, err)
	defer func() { _ = srv.Shutdown(context.Background()) }()

	assert.Nil(t, srv.a2aPublisher, "a2aPublisher must be nil when A2A is disabled")
	assert.Nil(t, srv.a2aOutboxWorker, "a2aOutboxWorker must be nil when A2A is disabled")

	srv.StartWorkers(t.Context())

	time.Sleep(50 * time.Millisecond)

	for _, rec := range capHandler.snapshot() {
		assert.Less(t, rec.level, slog.LevelWarn, "unexpected warning/error log with A2A disabled: %q", rec.msg)
	}
}
