package observability

import (
	"context"
	"log/slog"

	"github.com/goroute-ai/ai-gateway-go/internal/logger"
	"github.com/goroute-ai/ai-gateway-go/internal/requestctx"
)

// WithSkipOTLPLog marks ctx so ContextHandler writes records only to the primary
// stdout/stderr handler and skips OTLP log fan-out. Use this for internal OpenTelemetry
// export diagnostics to prevent recursive feedback storms when the collector is unreachable.
func WithSkipOTLPLog(ctx context.Context) context.Context {
	return requestctx.WithSkipOTLPLog(ctx)
}

// SkipOTLPLogFromContext reports whether OTLP log fan-out is suppressed for ctx.
func SkipOTLPLogFromContext(ctx context.Context) bool {
	return requestctx.SkipOTLPLogFromContext(ctx)
}

// NewLogFilterHandler wraps next with a minimum slog.Level floor and optional sample ratio
// in [0.0, 1.0]. Records at WARN or above are never sampled out (only gated by minLevel).
func NewLogFilterHandler(next slog.Handler, minLevel slog.Level, sampleRatio float64) slog.Handler {
	return logger.NewFilterHandler(next, minLevel, sampleRatio)
}
