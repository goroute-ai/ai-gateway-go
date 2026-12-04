package server

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strings"

	"github.com/google/uuid"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/logger"
)

// gatewayRequestID reuses the ID assigned by HTTPMiddleware so logs, provider
// requests, response headers, and spend records share one correlation value.
func gatewayRequestID(r *http.Request) string {
	if r == nil {
		return "req_" + uuid.NewString()
	}
	if id := logger.RequestIDFromContext(r.Context()); id != "" {
		return id
	}
	if id := boundedRequestID(r.Header.Get("X-Request-Id")); id != "" {
		return id
	}
	return "req_" + uuid.NewString()
}

// boundedRequestID keeps caller-supplied request IDs within the bounded ledger
// identifier limit, hashing oversized values deterministically.
func boundedRequestID(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if len(raw) <= domain.MaxSpendEventIdentifierLen {
		return raw
	}
	sum := sha256.Sum256([]byte(raw))
	return "req_" + hex.EncodeToString(sum[:16])
}
