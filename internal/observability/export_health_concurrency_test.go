package observability

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"go.opentelemetry.io/contrib/bridges/otelslog"
	sdklog "go.opentelemetry.io/otel/sdk/log"
)

type failingLogExporter struct {
	calls atomic.Int64
	err   error
}

func (f *failingLogExporter) Export(context.Context, []sdklog.Record) error {
	f.calls.Add(1)
	return f.err
}

func (f *failingLogExporter) Shutdown(context.Context) error   { return nil }
func (f *failingLogExporter) ForceFlush(context.Context) error { return nil }

// recursionTestHandler simulates ContextHandler's stdout + OTLP fan-out respecting SkipOTLPLogFromContext.
type recursionTestHandler struct {
	stdout slog.Handler
	otlp   slog.Handler
}

func (h *recursionTestHandler) Enabled(ctx context.Context, lvl slog.Level) bool {
	if h.stdout.Enabled(ctx, lvl) {
		return true
	}
	return !SkipOTLPLogFromContext(ctx) && h.otlp.Enabled(ctx, lvl)
}

func (h *recursionTestHandler) Handle(ctx context.Context, r slog.Record) error {
	if h.stdout.Enabled(ctx, r.Level) {
		_ = h.stdout.Handle(ctx, r)
	}
	if !SkipOTLPLogFromContext(ctx) && h.otlp.Enabled(ctx, r.Level) {
		_ = h.otlp.Handle(ctx, r)
	}
	return nil
}

func (h *recursionTestHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return &recursionTestHandler{stdout: h.stdout.WithAttrs(attrs), otlp: h.otlp.WithAttrs(attrs)}
}

func (h *recursionTestHandler) WithGroup(name string) slog.Handler {
	return &recursionTestHandler{stdout: h.stdout.WithGroup(name), otlp: h.otlp.WithGroup(name)}
}

func TestOTelErrorHandlerZeroRecursionWithFailingOTLPLogExporter(t *testing.T) {
	var stdoutBuf bytes.Buffer
	origDefault := slog.Default()
	t.Cleanup(func() { slog.SetDefault(origDefault) })

	tracker := newExportHealthTracker()
	registerGlobalOTelErrorHandler(tracker)
	t.Cleanup(func() {
		activeTrackerMu.Lock()
		if activeTracker == tracker {
			activeTracker = nil
		}
		activeTrackerMu.Unlock()
	})

	failingExp := &failingLogExporter{err: errors.New("collector 503 Bearer secret_collector_tok")}
	tracked := &trackedLogExporter{inner: failingExp, tracker: tracker}
	lp := sdklog.NewLoggerProvider(sdklog.WithProcessor(sdklog.NewSimpleProcessor(tracked)))
	t.Cleanup(func() { _ = lp.Shutdown(context.Background()) })

	otlpHandler := NewLogFilterHandler(
		otelslog.NewHandler("recursion-test", otelslog.WithLoggerProvider(lp)),
		slog.LevelInfo,
		1.0,
	)
	dualLogger := slog.New(&recursionTestHandler{
		stdout: slog.NewJSONHandler(&stdoutBuf, &slog.HandlerOptions{Level: slog.LevelInfo}),
		otlp:   otlpHandler,
	})
	slog.SetDefault(dualLogger)

	// Emit one normal INFO log. Its OTLP export fails -> triggers defaultOTelExportErrorLogger
	// with WithSkipOTLPLog -> writes to stdout ONLY and must NOT re-enter failingLogExporter!
	dualLogger.Info("normal application event")

	if got := failingExp.calls.Load(); got != 1 {
		t.Fatalf("expected failing OTLP log exporter called exactly once (zero recursion), got %d", got)
	}
	snap := tracker.snapshot()
	if snap.TotalErrors != 1 || snap.BySignal["logs"].ErrorCount != 1 {
		t.Fatalf("expected exactly 1 recorded logs export error (no sdk double-count), got %+v", snap)
	}
	if _, hasSDK := snap.BySignal["sdk"]; hasSDK {
		t.Fatalf("unexpected duplicate sdk error counter: %+v", snap.BySignal)
	}
	logged := stdoutBuf.String()
	if !strings.Contains(logged, "OpenTelemetry OTLP export error") {
		t.Fatalf("expected OTLP export error written to stdout, got: %s", logged)
	}
	if strings.Contains(logged, "secret_collector_tok") {
		t.Fatalf("OTLP export error leaked secret to stdout: %s", logged)
	}
}

type atomicCountHandler struct {
	infoCount atomic.Int64
	warnCount atomic.Int64
}

func (a *atomicCountHandler) Enabled(context.Context, slog.Level) bool { return true }
func (a *atomicCountHandler) Handle(_ context.Context, r slog.Record) error {
	if r.Level >= slog.LevelWarn {
		a.warnCount.Add(1)
	} else {
		a.infoCount.Add(1)
	}
	return nil
}
func (a *atomicCountHandler) WithAttrs([]slog.Attr) slog.Handler { return a }
func (a *atomicCountHandler) WithGroup(string) slog.Handler      { return a }

func TestExportHealthTrackerAndLogFilterConcurrency(t *testing.T) {
	tr := newExportHealthTracker()
	tr.logFn = func(string, string, int64) {}

	sink := &atomicCountHandler{}
	filtered := NewLogFilterHandler(sink, slog.LevelInfo, 0.25)
	l := slog.New(filtered)

	const workers = 32
	const iters = 100
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			for i := range iters {
				tr.recordSuccess("traces")
				if i%10 == 0 {
					tr.recordError("metrics", errors.New("transient 503"))
				}
				_ = tr.snapshot()
				l.Debug("suppressed debug")
				l.Info("sampled info")
				if i%20 == 0 {
					l.Warn("unsampled warn")
				}
			}
		})
	}
	wg.Wait()

	snap := tr.snapshot()
	if snap.BySignal["traces"].SuccessCount != workers*iters {
		t.Fatalf("expected %d trace successes, got %d", workers*iters, snap.BySignal["traces"].SuccessCount)
	}
	if snap.BySignal["metrics"].ErrorCount != workers*(iters/10) {
		t.Fatalf("expected %d metric errors, got %d", workers*(iters/10), snap.BySignal["metrics"].ErrorCount)
	}
	wantInfo := int64((workers * iters) / 4)
	if got := sink.infoCount.Load(); got != wantInfo {
		t.Fatalf("expected deterministic 25%% INFO sampling (%d), got %d", wantInfo, got)
	}
	wantWarn := int64(workers * (iters / 20))
	if got := sink.warnCount.Load(); got != wantWarn {
		t.Fatalf("expected 100%% WARN retention (%d), got %d", wantWarn, got)
	}
}

func TestTelemetryRuntimeRestartClearsActiveTrackerCleanly(t *testing.T) {
	rt1, err := NewTelemetryRuntime(context.Background(), config.OTelConfig{
		Enabled: true,
	}, nil, RuntimeOptions{})
	if err != nil {
		t.Fatalf("rt1: %v", err)
	}
	if err := rt1.Shutdown(context.Background()); err != nil {
		t.Fatalf("rt1 shutdown: %v", err)
	}
	activeTrackerMu.RLock()
	after1 := activeTracker
	activeTrackerMu.RUnlock()
	if after1 != nil {
		t.Fatal("expected activeTracker cleared after rt1 shutdown")
	}

	rt2, err := NewTelemetryRuntime(context.Background(), config.OTelConfig{
		Enabled: true,
	}, nil, RuntimeOptions{})
	if err != nil {
		t.Fatalf("rt2: %v", err)
	}
	activeTrackerMu.RLock()
	during2 := activeTracker
	activeTrackerMu.RUnlock()
	if during2 != rt2.exportHealth {
		t.Fatal("expected activeTracker bound to rt2")
	}
	if err := rt2.Shutdown(context.Background()); err != nil {
		t.Fatalf("rt2 shutdown: %v", err)
	}
}
