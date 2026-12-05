package logger

import (
	"context"
	"io"
	"log/slog"
	"testing"

	"github.com/goroute-ai/ai-gateway-go/internal/auth"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/observability"
)

type discardOTLPHandler struct{}

func (discardOTLPHandler) Enabled(context.Context, slog.Level) bool  { return true }
func (discardOTLPHandler) Handle(context.Context, slog.Record) error { return nil }
func (d discardOTLPHandler) WithAttrs([]slog.Attr) slog.Handler      { return d }
func (d discardOTLPHandler) WithGroup(string) slog.Handler           { return d }

func BenchmarkContextHandlerHandle_SuppressedDebugWithOTLP(b *testing.B) {
	filtered := NewFilterHandler(discardOTLPHandler{}, slog.LevelInfo, 1.0)
	l := NewWithOTLPHandler(Config{Level: "info", Format: "json", Output: io.Discard}, filtered)
	ctx := observability.WithTraceContext(context.Background(), observability.TraceContext{
		TraceID: "0123456789abcdef0123456789abcdef",
		SpanID:  "0123456789abcdef",
	})

	b.ReportAllocs()
	for b.Loop() {
		l.DebugContext(ctx, "health probe", slog.String("path", "/healthz"), slog.Int("status", 200))
	}
}

func BenchmarkContextHandlerHandle_CleanInfoFullAndSampled(b *testing.B) {
	ctx := observability.WithTraceContext(context.Background(), observability.TraceContext{
		TraceID: "0123456789abcdef0123456789abcdef",
		SpanID:  "0123456789abcdef",
	})
	ctx = WithRequestID(ctx, "req_bench_1")
	ctx = auth.WithIdentity(ctx, &domain.IdentityContext{
		OrgID:        "org_bench",
		TeamID:       "team_bench",
		VirtualKeyID: "vk_bench",
		KeyPrefix:    "sk-gw-bench",
		UserID:       "usr_bench",
	})

	for _, tc := range []struct {
		name  string
		ratio float64
	}{
		{"sample_1.0", 1.0},
		{"sample_0.1", 0.1},
	} {
		b.Run(tc.name, func(b *testing.B) {
			filtered := NewFilterHandler(discardOTLPHandler{}, slog.LevelInfo, tc.ratio)
			l := NewWithOTLPHandler(Config{Level: "info", Format: "json", Output: io.Discard}, filtered)
			b.ReportAllocs()
			for b.Loop() {
				l.InfoContext(ctx, "http request completed",
					slog.String("method", "POST"),
					slog.String("path", "/v1/chat/completions"),
					slog.Int("status", 200),
				)
			}
		})
	}
}
