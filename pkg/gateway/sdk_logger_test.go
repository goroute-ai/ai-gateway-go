package gateway

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"sync"
	"testing"

	"github.com/goroute-ai/ai-gateway-go/internal/logger"
	"github.com/goroute-ai/ai-gateway-go/internal/observability"
)

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) Reset() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.buf.Reset()
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestWithLoggerWrapsCustomHandlerWithContextAndScrubbing(t *testing.T) {
	orig := logger.L()
	t.Cleanup(func() { logger.SetGlobal(orig) })

	var buf lockedBuffer
	custom := slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelInfo}))

	client, err := New(
		WithLogger(custom),
		WithModelList(ModelEntry{
			ModelName: "fast",
			Model:     "openai/gpt-4o-mini",
			APIKey:    "dummy-sdk-logger-key",
		}),
	)
	if err != nil {
		t.Fatalf("New embedded client with custom logger: %v", err)
	}
	defer client.Close()

	if _, ok := logger.L().Handler().(*logger.ContextHandler); !ok {
		t.Fatalf("expected global logger wrapped in *logger.ContextHandler, got %T", logger.L().Handler())
	}

	buf.Reset()
	ctx := observability.WithTraceContext(context.Background(), observability.TraceContext{
		TraceID: "0123456789abcdef0123456789abcdef",
		SpanID:  "0123456789abcdef",
	})
	ctx = logger.WithRequestID(ctx, "req_sdk_wrap_1")
	groqFixture := "gsk_" + strings.Repeat("k", 24)
	logger.InfoContext(ctx, "sdk custom log Bearer "+strings.Repeat("t", 16),
		slog.String("api_key", groqFixture),
	)

	logged := buf.String()
	for _, forbidden := range []string{strings.Repeat("t", 16), strings.Repeat("k", 24)} {
		if strings.Contains(logged, forbidden) {
			t.Fatalf("custom SDK logger leaked %q: %s", forbidden, logged)
		}
	}
	for _, want := range []string{`"trace_id":"0123456789abcdef0123456789abcdef"`, `"request_id":"req_sdk_wrap_1"`} {
		if !strings.Contains(logged, want) {
			t.Fatalf("expected context field %s in custom SDK logger output: %s", want, logged)
		}
	}
}

func TestWithRemoteDoesNotMutateGlobalLogger(t *testing.T) {
	orig := logger.L()
	t.Cleanup(func() { logger.SetGlobal(orig) })

	var buf bytes.Buffer
	custom := slog.New(slog.NewJSONHandler(&buf, nil))

	_, err := New(
		WithRemote("https://gateway.example.com", "sk-gw-synthetic-remote-test"),
		WithLogger(custom),
	)
	if err != nil {
		t.Fatalf("New remote client: %v", err)
	}
	if logger.L() != orig {
		t.Fatal("expected WithRemote to leave global logger untouched")
	}
}

type sdkCaptureOTLPHandler struct {
	mu      sync.Mutex
	records []map[string]any
}

func (c *sdkCaptureOTLPHandler) Enabled(context.Context, slog.Level) bool { return true }
func (c *sdkCaptureOTLPHandler) Handle(_ context.Context, r slog.Record) error {
	m := map[string]any{"msg": r.Message}
	r.Attrs(func(a slog.Attr) bool {
		m[a.Key] = a.Value.Any()
		return true
	})
	c.mu.Lock()
	c.records = append(c.records, m)
	c.mu.Unlock()
	return nil
}
func (c *sdkCaptureOTLPHandler) Reset() {
	c.mu.Lock()
	c.records = nil
	c.mu.Unlock()
}
func (c *sdkCaptureOTLPHandler) Snapshot() []map[string]any {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]map[string]any, len(c.records))
	copy(out, c.records)
	return out
}
func (c *sdkCaptureOTLPHandler) WithAttrs([]slog.Attr) slog.Handler { return c }
func (c *sdkCaptureOTLPHandler) WithGroup(string) slog.Handler      { return c }

func TestWithLoggerPreservesOTLPFanOutAndGroupNesting(t *testing.T) {
	orig := logger.L()
	t.Cleanup(func() {
		logger.SetOTLPHandler(nil)
		logger.SetGlobal(orig)
	})

	var primaryBuf lockedBuffer
	custom := slog.New(slog.NewJSONHandler(&primaryBuf, &slog.HandlerOptions{Level: slog.LevelInfo}))
	otlpCap := &sdkCaptureOTLPHandler{}
	logger.SetOTLPHandler(otlpCap)

	client, err := New(
		WithLogger(custom),
		WithModelList(ModelEntry{
			ModelName: "fast",
			Model:     "openai/gpt-4o-mini",
			APIKey:    "test-sdk-otlp-key",
		}),
	)
	if err != nil {
		t.Fatalf("New embedded client: %v", err)
	}
	defer client.Close()

	primaryBuf.Reset()
	otlpCap.Reset()
	ctx := logger.WithRequestID(context.Background(), "req_sdk_otlp_group")
	logger.L().WithGroup("upstream").InfoContext(ctx, "grouped sdk call",
		slog.String("secret", "sk-live-sdkgroupsecret999"),
		slog.Int("status", 502),
	)

	if strings.Contains(primaryBuf.String(), "sdkgroupsecret999") {
		t.Fatalf("primary SDK logger leaked grouped secret: %s", primaryBuf.String())
	}
	records := otlpCap.Snapshot()
	var rec map[string]any
	for _, r := range records {
		if r["msg"] == "grouped sdk call" {
			rec = r
		}
	}
	if rec == nil {
		t.Fatalf("expected OTLP handler to receive grouped SDK record; got %+v", records)
	}
	if rec["request_id"] != "req_sdk_otlp_group" {
		t.Fatalf("expected request_id on OTLP record, got %+v", rec)
	}
	grp, ok := rec["upstream"].([]slog.Attr)
	if !ok || len(grp) != 2 || grp[0].Value.String() != "sk-[REDACTED]" {
		t.Fatalf("expected nested scrubbed upstream group on OTLP record, got %#v", rec["upstream"])
	}
}
