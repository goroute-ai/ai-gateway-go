package domain_test

import (
	"testing"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
)

func TestClassifyUpstreamStatus(t *testing.T) {
	t.Parallel()

	const (
		statusBadGateway         = 502
		statusServiceUnavailable = 503
	)

	t.Run("auth error maps to 502 without retry", func(t *testing.T) {
		got := domain.ClassifyUpstreamStatus(domain.ProviderOpenAI, 401, "bad key", 0)
		if got.StatusCode != statusBadGateway || got.Type != domain.ErrorTypeAuthentication || !got.AuthFailure || got.Retryable || !got.DefinitelyNotAccepted {
			t.Fatalf("unexpected classification: %+v", got)
		}
	})

	t.Run("529 overloaded maps to 503 retryable", func(t *testing.T) {
		got := domain.ClassifyUpstreamStatus(domain.ProviderAnthropic, 529, "overloaded", 5)
		if got.StatusCode != statusServiceUnavailable || got.Type != domain.ErrorTypeUpstream || !got.Retryable || got.RetryAfterSec != 5 {
			t.Fatalf("unexpected classification: %+v", got)
		}
	})
}
