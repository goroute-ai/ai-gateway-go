package adapter

import (
	"context"
	"fmt"
	"net/http"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
)

type requireStreamDoneKey struct{}

// WithRequireStreamDone configures whether SSE completion streams must observe an explicit
// [DONE] sentinel before EOF (rather than accepting a clean EOF after a finish_reason chunk).
func WithRequireStreamDone(ctx context.Context, required bool) context.Context {
	return context.WithValue(ctx, requireStreamDoneKey{}, required)
}

// RequireStreamDone reports whether the stream context mandates an explicit [DONE] sentinel.
func RequireStreamDone(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	v, _ := ctx.Value(requireStreamDoneKey{}).(bool)
	return v
}

// IsIncompleteStreamEOF reports whether an SSE completion stream ended without a valid terminator.
func IsIncompleteStreamEOF(ctx context.Context, sawDone, sawFinish bool) bool {
	if ctx != nil && ctx.Err() != nil {
		return false
	}
	if RequireStreamDone(ctx) {
		return !sawDone
	}
	return !sawDone && !sawFinish
}

// TerminalStreamChunk returns an internal, non-serializable terminal error marker
// for legacy channel-based completion streams, preserving cause details when available.
func TerminalStreamChunk(provider domain.ProviderType, cause error) domain.CanonicalStreamChunk {
	msg := "Upstream completion stream ended unexpectedly"
	if cause != nil {
		msg = fmt.Sprintf("%s: %v", msg, cause)
	}
	return domain.CanonicalStreamChunk{Err: &domain.GatewayError{
		StatusCode: http.StatusBadGateway,
		Type:       domain.ErrorTypeUpstream,
		Code:       "upstream_stream_incomplete",
		Message:    msg,
		Provider:   provider,
		Retryable:  true,
	}}
}
