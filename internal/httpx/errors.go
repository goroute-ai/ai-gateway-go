package httpx

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
)

// WriteRateLimitHeaders writes standard X-RateLimit-* headers onto w when meta is non-nil.
func WriteRateLimitHeaders(w http.ResponseWriter, meta *domain.RateLimitHeaderMetadata) {
	if w == nil || meta == nil {
		return
	}
	h := w.Header()
	if meta.LimitRequests > 0 {
		h.Set("X-RateLimit-Limit-Requests", strconv.Itoa(meta.LimitRequests))
		rem := max(meta.RemainingRequests, 0)
		h.Set("X-RateLimit-Remaining-Requests", strconv.Itoa(rem))
		resetSec := max(meta.ResetRequestsSeconds, 0)
		h.Set("X-RateLimit-Reset-Requests", fmt.Sprintf("%ds", resetSec))
	}
	if meta.LimitTokens > 0 {
		h.Set("X-RateLimit-Limit-Tokens", strconv.Itoa(meta.LimitTokens))
		rem := max(meta.RemainingTokens, 0)
		h.Set("X-RateLimit-Remaining-Tokens", strconv.Itoa(rem))
		resetSec := max(meta.ResetTokensSeconds, 0)
		h.Set("X-RateLimit-Reset-Tokens", fmt.Sprintf("%ds", resetSec))
	}
	if meta.Scope != "" {
		h.Set("X-RateLimit-Scope", meta.Scope)
	}
	if meta.LimitType != "" {
		h.Set("X-RateLimit-Type", meta.LimitType)
	}
	if meta.ResetAt != "" {
		h.Set("X-RateLimit-Reset-At", meta.ResetAt)
	}
}

func normalizeGatewayError(err error) *domain.GatewayError {
	var gwErr *domain.GatewayError
	if !errors.As(err, &gwErr) || gwErr == nil {
		msg := "internal server error"
		if err != nil {
			msg = err.Error()
		}
		gwErr = &domain.GatewayError{
			StatusCode: http.StatusInternalServerError,
			Type:       domain.ErrorTypeServer,
			Code:       "internal_server_error",
			Message:    msg,
		}
	}
	if gwErr.StatusCode == 0 {
		gwErr.StatusCode = http.StatusInternalServerError
	}
	return gwErr
}

func mapAnthropicErrorType(gwErr *domain.GatewayError) string {
	if gwErr.StatusCode == 529 || gwErr.Code == "overloaded_error" {
		return "overloaded_error"
	}
	switch gwErr.Type {
	case domain.ErrorTypeInvalidRequest, domain.ErrorTypeAuthentication, domain.ErrorTypePermission, domain.ErrorTypeNotFound, domain.ErrorTypeRateLimit:
		return string(gwErr.Type)
	case domain.ErrorTypeBudgetExceeded:
		return string(domain.ErrorTypeRateLimit)
	default:
		return "api_error"
	}
}

// WriteHTTPError serializes a GatewayError into an HTTP response with proper headers.
func WriteHTTPError(w http.ResponseWriter, err error) {
	gwErr := normalizeGatewayError(err)
	if gwErr.RetryAfterSec > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(gwErr.RetryAfterSec))
	}
	WriteRateLimitHeaders(w, gwErr.RateLimitMeta)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(gwErr.StatusCode)
	_ = json.NewEncoder(w).Encode(domain.OpenAIErrorEnvelope{Error: gwErr})
}

// WriteAnthropicHTTPError serializes a GatewayError into an Anthropic-compatible HTTP error envelope.
func WriteAnthropicHTTPError(w http.ResponseWriter, err error) {
	gwErr := normalizeGatewayError(err)
	if gwErr.RetryAfterSec > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(gwErr.RetryAfterSec))
	}
	WriteRateLimitHeaders(w, gwErr.RateLimitMeta)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(gwErr.StatusCode)
	_ = json.NewEncoder(w).Encode(domain.AnthropicErrorEnvelope{
		Type: "error",
		Error: &domain.AnthropicErrorBody{
			Type:    mapAnthropicErrorType(gwErr),
			Message: gwErr.Message,
		},
	})
}
