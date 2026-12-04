package router

import (
	"errors"
	"fmt"
	"net/http"
	"testing"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

func TestClassifyNonChatResolutionError(t *testing.T) {
	spec := nonChatSpec[string]{
		NotFoundCode:    "custom_not_found",
		NotFoundMessage: "custom missing",
	}

	t.Run("storage not found becomes 404", func(t *testing.T) {
		err := classifyNonChatResolutionError(fmt.Errorf("wrapped: %w", storage.ErrNotFound), spec)
		var gwErr *domain.GatewayError
		if !errors.As(err, &gwErr) {
			t.Fatalf("expected GatewayError, got %v", err)
		}
		if gwErr.StatusCode != http.StatusNotFound || gwErr.Code != "custom_not_found" {
			t.Fatalf("unexpected not-found error: %+v", gwErr)
		}
	})

	t.Run("infrastructure failure becomes 503", func(t *testing.T) {
		err := classifyNonChatResolutionError(errors.New("db down"), spec)
		var gwErr *domain.GatewayError
		if !errors.As(err, &gwErr) {
			t.Fatalf("expected GatewayError, got %v", err)
		}
		if gwErr.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("expected 503, got %d", gwErr.StatusCode)
		}
	})

	t.Run("gateway not found becomes 404", func(t *testing.T) {
		err := classifyNonChatResolutionError(&domain.GatewayError{
			StatusCode: http.StatusNotFound,
			Type:       domain.ErrorTypeNotFound,
			Code:       "model_not_found",
		}, spec)
		var gwErr *domain.GatewayError
		if !errors.As(err, &gwErr) {
			t.Fatalf("expected GatewayError, got %v", err)
		}
		if gwErr.StatusCode != http.StatusNotFound || gwErr.Code != "custom_not_found" {
			t.Fatalf("unexpected not-found error: %+v", gwErr)
		}
	})
}
