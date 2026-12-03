package adapter

import (
	"fmt"
	"net/http"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
)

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
