package requestctx

import "context"

type traceContextKey struct{}
type skipOTLPLogKey struct{}

// TraceContext holds W3C Distributed Tracing identifiers (`traceparent`).
type TraceContext struct {
	TraceID     string `json:"trace_id"`
	SpanID      string `json:"span_id"`
	TraceParent string `json:"traceparent"`
}

// WithTraceContext attaches a TraceContext to ctx.
func WithTraceContext(ctx context.Context, tc TraceContext) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, traceContextKey{}, tc)
}

// TraceFromContext retrieves the TraceContext from ctx.
func TraceFromContext(ctx context.Context) TraceContext {
	if ctx == nil {
		return TraceContext{}
	}
	if val, ok := ctx.Value(traceContextKey{}).(TraceContext); ok {
		return val
	}
	return TraceContext{}
}

// WithSkipOTLPLog marks ctx so log records are emitted only to the primary stdout/stderr
// handler and skipped by OTLP log fan-out. Use this for internal OpenTelemetry export
// diagnostics to prevent recursive feedback storms when the collector is unreachable.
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
