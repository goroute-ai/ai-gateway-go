package server

import (
	"errors"
	"net/http"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

// writeConflictIfAny writes a sanitized HTTP 409 Conflict GatewayError when err wraps
// storage.ErrConflict, returning true if the response was handled.
func writeConflictIfAny(w http.ResponseWriter, err error, code, message string) bool {
	if !errors.Is(err, storage.ErrConflict) {
		return false
	}
	if code == "" {
		code = "already_exists"
	}
	if message == "" {
		message = "Resource already exists"
	}
	domain.WriteHTTPError(w, &domain.GatewayError{
		StatusCode: http.StatusConflict,
		Type:       domain.ErrorTypeInvalidRequest,
		Code:       code,
		Message:    message,
	})
	return true
}
