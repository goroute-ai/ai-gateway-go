package server

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/ratelimit"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

func TestWithRequestQuotaStateRejectsOversizedAndControlAttributes(t *testing.T) {
	id := &domain.IdentityContext{OrgID: "org", VirtualKeyID: "vk"}

	if _, _, err := withRequestQuotaState(context.Background(), nil, id, strings.Repeat("u", 129), nil, nil); err == nil {
		t.Fatal("expected oversized end_user to be rejected")
	}
	req := &http.Request{Header: http.Header{}}
	req.Header.Set("X-Gateway-Session-Id", strings.Repeat("s", 129))
	if _, _, err := withRequestQuotaState(context.Background(), req, id, "", nil, nil); err == nil {
		t.Fatal("expected oversized session id to be rejected")
	}
	if _, _, err := withRequestQuotaState(context.Background(), nil, id, "bad\x00user", nil, nil); err == nil {
		t.Fatal("expected control-character end_user to be rejected")
	}
	if _, state, err := withRequestQuotaState(context.Background(), nil, id, strings.Repeat("u", 128), nil, nil); err != nil || state.EndUserID == "" {
		t.Fatalf("expected 128-char end_user to be accepted, got err=%v", err)
	}
}

func TestRegisterSessionCapsActiveSessionsPerKey(t *testing.T) {
	mr := miniredis.RunT(t)
	fabric := storage.NewRedisFabric(mr.Addr(), "", 0)
	t.Cleanup(func() { _ = fabric.Client().Close() })
	limiter := ratelimit.NewLimiter(fabric, 60, 300)

	ctx := context.Background()
	for i := 0; i < 3; i++ {
		if err := limiter.RegisterSession(ctx, "org", "vk", "session-"+string(rune('a'+i)), 3, time.Hour); err != nil {
			t.Fatalf("session %d should be admitted: %v", i, err)
		}
	}
	err := limiter.RegisterSession(ctx, "org", "vk", "session-rotated", 3, time.Hour)
	var gwErr *domain.GatewayError
	if err == nil || !errors.As(err, &gwErr) || gwErr.Code != "session_cardinality_exceeded" {
		t.Fatalf("expected session cardinality rejection, got %v", err)
	}
	// Reusing an existing session remains allowed.
	if err := limiter.RegisterSession(ctx, "org", "vk", "session-a", 3, time.Hour); err != nil {
		t.Fatalf("reusing an existing session should be allowed: %v", err)
	}
}

func TestValidateThrottleRequiresRateLimit(t *testing.T) {
	rec := httptest.NewRecorder()
	if validateThrottleRequiresRateLimit(rec, true, 0, 0) {
		t.Fatal("expected budget-only throttle configuration to be rejected")
	}
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", rec.Code)
	}
	if !validateThrottleRequiresRateLimit(httptest.NewRecorder(), true, 10, 0) {
		t.Fatal("positive RPM should permit throttle")
	}
}
