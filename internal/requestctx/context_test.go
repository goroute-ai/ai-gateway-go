package requestctx_test

import (
	"context"
	"testing"

	"github.com/goroute-ai/ai-gateway-go/internal/requestctx"
)

func TestTraceContextRoundTrip(t *testing.T) {
	t.Parallel()

	want := requestctx.TraceContext{
		TraceID:     "0123456789abcdef0123456789abcdef",
		SpanID:      "0123456789abcdef",
		TraceParent: "00-0123456789abcdef0123456789abcdef-0123456789abcdef-01",
	}
	ctx := requestctx.WithTraceContext(context.Background(), want)
	if got := requestctx.TraceFromContext(ctx); got != want {
		t.Fatalf("TraceFromContext() = %+v, want %+v", got, want)
	}
	if got := requestctx.TraceFromContext(context.Background()); got != (requestctx.TraceContext{}) {
		t.Fatalf("expected empty TraceContext for bare context, got %+v", got)
	}
}

func TestSkipOTLPLogRoundTrip(t *testing.T) {
	t.Parallel()

	if requestctx.SkipOTLPLogFromContext(context.Background()) {
		t.Fatal("expected SkipOTLPLogFromContext(Background) = false")
	}
	ctx := requestctx.WithSkipOTLPLog(context.Background())
	if !requestctx.SkipOTLPLogFromContext(ctx) {
		t.Fatal("expected SkipOTLPLogFromContext = true after WithSkipOTLPLog")
	}
}
