package router

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
)

func TestEffectiveRetryPolicy_ExplicitZeroDisablesTimeoutRetries(t *testing.T) {
	zero := 0
	eff := effectiveRetryPolicy(config.RouterConfig{
		DefaultMaxRetries:      3,
		TimeoutRetriesOverride: &zero,
	}, nil)
	if eff.TimeoutRetries != 0 {
		t.Fatalf("explicit timeout_retries=0 must disable timeout retries, got %d", eff.TimeoutRetries)
	}
	if eff.ServerErrorRetries != 3 {
		t.Fatalf("other retry classes must still inherit DefaultMaxRetries, got %d", eff.ServerErrorRetries)
	}
}

func TestJitteredRetryAfter_NeverShortensUpstreamWait(t *testing.T) {
	ra := 2 * time.Second
	for i := 0; i < 100; i++ {
		got := jitteredRetryAfter(ra)
		if got <= ra {
			t.Fatalf("jittered Retry-After %s must be strictly greater than %s", got, ra)
		}
		if got > ra+time.Second+time.Nanosecond {
			t.Fatalf("jittered Retry-After %s exceeds the 1s jitter ceiling", got)
		}
	}
	if got := CalculateBackoffWithMaxRetryAfter(0, 2, 10*time.Millisecond, time.Minute, time.Minute); got <= 2*time.Second {
		t.Fatalf("CalculateBackoffWithMaxRetryAfter must add positive jitter, got %s", got)
	}
}

func TestIsAmbiguousTimeoutErr_SeparatesTransportFromExplicitRejection(t *testing.T) {
	if !isAmbiguousTimeoutErr(context.DeadlineExceeded) {
		t.Fatal("context deadline must be ambiguous")
	}
	if !isAmbiguousTimeoutErr(&domain.GatewayError{StatusCode: 504, Code: "upstream_timeout"}) {
		t.Fatal("504 timeout must be ambiguous")
	}
	if isAmbiguousTimeoutErr(&domain.GatewayError{StatusCode: 408, Code: "request_timeout"}) {
		t.Fatal("explicit 408 rejection must not be treated as ambiguous")
	}
	if isAmbiguousTimeoutErr(errors.New("connection reset by peer")) {
		t.Fatal("untyped transport errors must not be treated as ambiguous timeouts")
	}
}
