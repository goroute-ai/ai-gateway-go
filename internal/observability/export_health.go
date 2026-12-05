package observability

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/redaction"
	"go.opentelemetry.io/otel"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
)

const defaultOTelErrorLogInterval = 30 * time.Second

// OTelSignalExportHealth reports per-signal OTLP/HTTP export health counters and timestamps.
type OTelSignalExportHealth struct {
	SuccessCount  int64  `json:"success_count"`
	ErrorCount    int64  `json:"error_count"`
	LastError     string `json:"last_error,omitempty"`
	LastSuccessAt string `json:"last_success_at,omitempty"`
}

// OTelExportHealthSnapshot summarizes OTLP/HTTP export health across all active signals.
type OTelExportHealthSnapshot struct {
	TotalErrors   int64                             `json:"total_errors"`
	LastError     string                            `json:"last_error,omitempty"`
	LastSuccessAt string                            `json:"last_success_at,omitempty"`
	BySignal      map[string]OTelSignalExportHealth `json:"by_signal,omitempty"`
}

type signalHealthState struct {
	successCount  int64
	errorCount    int64
	lastError     string
	lastSuccessAt time.Time
	lastLoggedAt  time.Time
}

// exportHealthTracker records thread-safe per-signal export successes and failures and
// emits rate-limited stdout-only diagnostics (via WithSkipOTLPLog) to avoid recursive
// OTLP error-logging feedback loops when the collector is unreachable.
type exportHealthTracker struct {
	mu             sync.Mutex
	minLogInterval time.Duration
	now            func() time.Time
	logFn          func(signal, sanitizedErr string, errCount int64)
	totalErrors    int64
	lastError      string
	lastSuccessAt  time.Time
	signals        map[string]*signalHealthState
}

func newExportHealthTracker() *exportHealthTracker {
	return &exportHealthTracker{
		minLogInterval: defaultOTelErrorLogInterval,
		now:            func() time.Time { return time.Now().UTC() },
		logFn:          defaultOTelExportErrorLogger,
		signals:        make(map[string]*signalHealthState),
	}
}

func defaultOTelExportErrorLogger(signal, sanitizedErr string, errCount int64) {
	slog.ErrorContext(
		WithSkipOTLPLog(context.Background()),
		"OpenTelemetry OTLP export error",
		slog.String("component", "observability"),
		slog.String("otel_signal", signal),
		slog.Int64("export_error_count", errCount),
		slog.String("error", sanitizedErr),
	)
}

func (t *exportHealthTracker) recordSuccess(signal string) {
	if t == nil {
		return
	}
	now := t.now()
	t.mu.Lock()
	st := t.ensureSignalLocked(signal)
	st.successCount++
	st.lastSuccessAt = now
	if now.After(t.lastSuccessAt) {
		t.lastSuccessAt = now
	}
	t.mu.Unlock()
}

func (t *exportHealthTracker) recordError(signal string, err error) {
	if t == nil || err == nil {
		return
	}
	sanitized := redaction.Error(err)
	now := t.now()

	var shouldLog bool
	var errCount int64

	t.mu.Lock()
	st := t.ensureSignalLocked(signal)
	st.errorCount++
	st.lastError = sanitized
	t.totalErrors++
	t.lastError = sanitized
	errCount = st.errorCount
	if st.lastLoggedAt.IsZero() || now.Sub(st.lastLoggedAt) >= t.minLogInterval {
		st.lastLoggedAt = now
		shouldLog = true
	}
	logFn := t.logFn
	t.mu.Unlock()

	if shouldLog && logFn != nil {
		logFn(signal, sanitized, errCount)
	}
}

func (t *exportHealthTracker) ensureSignalLocked(signal string) *signalHealthState {
	if signal == "" {
		signal = "sdk"
	}
	st, ok := t.signals[signal]
	if !ok {
		st = &signalHealthState{}
		t.signals[signal] = st
	}
	return st
}

func (t *exportHealthTracker) snapshot() OTelExportHealthSnapshot {
	if t == nil {
		return OTelExportHealthSnapshot{}
	}
	t.mu.Lock()
	defer t.mu.Unlock()

	snap := OTelExportHealthSnapshot{
		TotalErrors: t.totalErrors,
		LastError:   t.lastError,
	}
	if !t.lastSuccessAt.IsZero() {
		snap.LastSuccessAt = t.lastSuccessAt.UTC().Format(time.RFC3339)
	}
	if len(t.signals) > 0 {
		snap.BySignal = make(map[string]OTelSignalExportHealth, len(t.signals))
		for sig, st := range t.signals {
			entry := OTelSignalExportHealth{
				SuccessCount: st.successCount,
				ErrorCount:   st.errorCount,
				LastError:    st.lastError,
			}
			if !st.lastSuccessAt.IsZero() {
				entry.LastSuccessAt = st.lastSuccessAt.UTC().Format(time.RFC3339)
			}
			snap.BySignal[sig] = entry
		}
	}
	return snap
}

var (
	otelErrHandlerOnce sync.Once
	activeTrackerMu    sync.RWMutex
	activeTracker      *exportHealthTracker
)

// reportedExportError marks an exporter error that was already recorded by a per-signal
// tracked exporter so the global otel.ErrorHandler does not double-count it under "sdk".
type reportedExportError struct {
	err error
}

func (e reportedExportError) Error() string { return e.err.Error() }
func (e reportedExportError) Unwrap() error { return e.err }

// registerGlobalOTelErrorHandler installs a single process-wide otel.ErrorHandler that
// routes unattributed SDK errors to the active tracker's rate-limited stdout-only logger,
// avoiding recursive OTLP fan-out and unbounded handler chaining across restarts/tests.
func registerGlobalOTelErrorHandler(tracker *exportHealthTracker) {
	activeTrackerMu.Lock()
	activeTracker = tracker
	activeTrackerMu.Unlock()

	otelErrHandlerOnce.Do(func() {
		otel.SetErrorHandler(otel.ErrorHandlerFunc(func(err error) {
			if err == nil {
				return
			}
			if _, already := errors.AsType[reportedExportError](err); already {
				return
			}
			activeTrackerMu.RLock()
			tr := activeTracker
			activeTrackerMu.RUnlock()
			if tr != nil {
				tr.recordError("sdk", err)
				return
			}
			defaultOTelExportErrorLogger("sdk", redaction.Error(err), 1)
		}))
	})
}

// trackedSpanExporter wraps a Trace SpanExporter to record per-signal export health.
type trackedSpanExporter struct {
	inner   sdktrace.SpanExporter
	tracker *exportHealthTracker
}

func (e *trackedSpanExporter) ExportSpans(ctx context.Context, spans []sdktrace.ReadOnlySpan) error {
	err := e.inner.ExportSpans(ctx, spans)
	if err != nil {
		e.tracker.recordError("traces", err)
		return reportedExportError{err: err}
	}
	if len(spans) > 0 {
		e.tracker.recordSuccess("traces")
	}
	return nil
}

func (e *trackedSpanExporter) Shutdown(ctx context.Context) error {
	return e.inner.Shutdown(ctx)
}

// trackedMetricExporter wraps a Metric Exporter to record per-signal export health.
type trackedMetricExporter struct {
	inner   sdkmetric.Exporter
	tracker *exportHealthTracker
}

func (e *trackedMetricExporter) Temporality(kind sdkmetric.InstrumentKind) metricdata.Temporality {
	return e.inner.Temporality(kind)
}

func (e *trackedMetricExporter) Aggregation(kind sdkmetric.InstrumentKind) sdkmetric.Aggregation {
	return e.inner.Aggregation(kind)
}

func (e *trackedMetricExporter) Export(ctx context.Context, rm *metricdata.ResourceMetrics) error {
	err := e.inner.Export(ctx, rm)
	if err != nil {
		e.tracker.recordError("metrics", err)
		return reportedExportError{err: err}
	}
	e.tracker.recordSuccess("metrics")
	return nil
}

func (e *trackedMetricExporter) ForceFlush(ctx context.Context) error {
	return e.inner.ForceFlush(ctx)
}

func (e *trackedMetricExporter) Shutdown(ctx context.Context) error {
	return e.inner.Shutdown(ctx)
}

// trackedLogExporter wraps a Log Exporter to record per-signal export health.
type trackedLogExporter struct {
	inner   sdklog.Exporter
	tracker *exportHealthTracker
}

func (e *trackedLogExporter) Export(ctx context.Context, records []sdklog.Record) error {
	err := e.inner.Export(ctx, records)
	if err != nil {
		e.tracker.recordError("logs", err)
		return reportedExportError{err: err}
	}
	if len(records) > 0 {
		e.tracker.recordSuccess("logs")
	}
	return nil
}

func (e *trackedLogExporter) Shutdown(ctx context.Context) error {
	return e.inner.Shutdown(ctx)
}

func (e *trackedLogExporter) ForceFlush(ctx context.Context) error {
	return e.inner.ForceFlush(ctx)
}
