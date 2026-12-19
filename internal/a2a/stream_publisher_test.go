package a2a

import (
	"context"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/logger"
	"github.com/goroute-ai/ai-gateway-go/internal/security/network"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type capturedLogRecord struct {
	level slog.Level
	msg   string
}

type capturingSlogHandler struct {
	mu      sync.Mutex
	records []capturedLogRecord
}

func (h *capturingSlogHandler) Enabled(context.Context, slog.Level) bool { return true }

func (h *capturingSlogHandler) Handle(_ context.Context, r slog.Record) error {
	h.mu.Lock()
	h.records = append(h.records, capturedLogRecord{level: r.Level, msg: r.Message})
	h.mu.Unlock()
	return nil
}

func (h *capturingSlogHandler) WithAttrs([]slog.Attr) slog.Handler { return h }

func (h *capturingSlogHandler) WithGroup(string) slog.Handler { return h }

func (h *capturingSlogHandler) snapshot() []capturedLogRecord {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]capturedLogRecord, len(h.records))
	copy(out, h.records)
	return out
}

func TestStreamPublisherStartWithoutRedisSkipsLoopAndEmitsNoWarnings(t *testing.T) {
	orig := logger.L()
	t.Cleanup(func() { logger.SetGlobal(orig) })

	capHandler := &capturingSlogHandler{}
	logger.SetGlobal(logger.NewWithHandler(capHandler))

	repo := storage.NewMemoryRepository()
	publisher := NewStreamPublisher(repo, nil, 15*time.Millisecond)

	ctx := t.Context()

	publisher.Start(ctx)
	time.Sleep(150 * time.Millisecond)

	// Stop must be idempotent and safe when Start skipped spawning the loop.
	publisher.Stop()
	publisher.Stop()

	// PublishPending must preserve its explicit error contract when called directly without Redis.
	err := publisher.PublishPending(ctx)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "requires Redis")

	for _, rec := range capHandler.snapshot() {
		assert.Less(t, rec.level, slog.LevelWarn, "unexpected warning/error log emitted without Redis: %q", rec.msg)
	}
}

func TestA2AWorkersNilAndIdempotentStop(t *testing.T) {
	var nilPub *StreamPublisher
	nilPub.Start(context.Background())
	nilPub.Stop()

	var nilOutbox *OutboxWorker
	nilOutbox.Start(context.Background())
	nilOutbox.Stop()

	repo := storage.NewMemoryRepository()
	netPolicy, err := network.NewPolicy(config.OutboundSSRFConfig{
		AllowedSchemes: []string{"https"},
	})
	require.NoError(t, err)

	worker := NewOutboxWorker(repo, netPolicy, 2, 20*time.Millisecond)
	ctx := t.Context()

	worker.Start(ctx)
	worker.Stop()
	worker.Stop()
}
