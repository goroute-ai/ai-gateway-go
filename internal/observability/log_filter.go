package observability

import (
	"context"
	"log/slog"
	"sync/atomic"
)

type skipOTLPLogKey struct{}

// WithSkipOTLPLog marks ctx so ContextHandler writes records only to the primary
// stdout/stderr handler and skips OTLP log fan-out. Use this for internal OpenTelemetry
// export diagnostics to prevent recursive feedback storms when the collector is unreachable.
func WithSkipOTLPLog(ctx context.Context) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, skipOTLPLogKey{}, true)
}

// SkipOTLPLogFromContext reports whether OTLP log fan-out is suppressed for ctx.
func SkipOTLPLogFromContext(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	skip, _ := ctx.Value(skipOTLPLogKey{}).(bool)
	return skip
}

const samplePrecision uint64 = 10000

// logFilterHandler wraps an OTLP slog.Handler to enforce a minimum severity floor
// (preventing DEBUG/health-probe floods when sdk/log.BatchProcessor.Enabled returns true)
// and optional deterministic sampling for sub-WARN records.
type logFilterHandler struct {
	next      slog.Handler
	minLevel  slog.Level
	threshold uint64 // out of samplePrecision (0..10000); >=10000 means 100%
	seq       *atomic.Uint64
}

// NewLogFilterHandler wraps next with a minimum slog.Level floor and optional sample ratio
// in [0.0, 1.0]. Records at WARN or above are never sampled out (only gated by minLevel).
func NewLogFilterHandler(next slog.Handler, minLevel slog.Level, sampleRatio float64) slog.Handler {
	if next == nil {
		return nil
	}
	threshold := samplePrecision
	switch {
	case sampleRatio <= 0:
		threshold = 0
	case sampleRatio < 1.0:
		threshold = uint64(sampleRatio * float64(samplePrecision))
		if threshold == 0 {
			threshold = 1
		}
	}
	return &logFilterHandler{
		next:      next,
		minLevel:  minLevel,
		threshold: threshold,
		seq:       &atomic.Uint64{},
	}
}

func (f *logFilterHandler) Enabled(ctx context.Context, level slog.Level) bool {
	if f == nil || f.next == nil || SkipOTLPLogFromContext(ctx) {
		return false
	}
	if level < f.minLevel {
		return false
	}
	return f.next.Enabled(ctx, level)
}

func (f *logFilterHandler) Handle(ctx context.Context, r slog.Record) error {
	if f == nil || f.next == nil || SkipOTLPLogFromContext(ctx) {
		return nil
	}
	if r.Level < f.minLevel {
		return nil
	}
	if r.Level < slog.LevelWarn && f.threshold < samplePrecision {
		if f.threshold == 0 {
			return nil
		}
		n := f.seq.Add(1)
		if (n*f.threshold)/samplePrecision == ((n-1)*f.threshold)/samplePrecision {
			return nil
		}
	}
	return f.next.Handle(ctx, r)
}

func (f *logFilterHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	if f == nil || f.next == nil {
		return f
	}
	return &logFilterHandler{
		next:      f.next.WithAttrs(attrs),
		minLevel:  f.minLevel,
		threshold: f.threshold,
		seq:       f.seq,
	}
}

func (f *logFilterHandler) WithGroup(name string) slog.Handler {
	if f == nil || f.next == nil || name == "" {
		return f
	}
	return &logFilterHandler{
		next:      f.next.WithGroup(name),
		minLevel:  f.minLevel,
		threshold: f.threshold,
		seq:       f.seq,
	}
}
