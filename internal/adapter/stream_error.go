package adapter

import (
	"net/http"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
)

// TerminalStreamChunk returns an internal, non-serializable terminal error marker
// for legacy channel-based completion streams.
func TerminalStreamChunk(provider domain.ProviderType) domain.CanonicalStreamChunk {
	return domain.CanonicalStreamChunk{Err: &domain.GatewayError{
		StatusCode: http.StatusBadGateway,
		Type:       domain.ErrorTypeUpstream,
		Code:       "upstream_stream_incomplete",
		Message:    "Upstream completion stream ended unexpectedly",
		Provider:   provider,
		Retryable:  true,
	}}
}
