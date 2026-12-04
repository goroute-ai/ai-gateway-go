package server

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
)

func TestNormalizeAndDeduplicateTags_BoundsAndCaseFolding(t *testing.T) {
	got, err := normalizeAndDeduplicateTags([]string{"Prod", "prod", " staging ", ""})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(got) != 2 || got[0] != "Prod" || got[1] != "staging" {
		t.Fatalf("expected case-insensitive dedupe [Prod staging], got %v", got)
	}

	var tooMany []string
	for i := 0; i < maxRoutingTags+1; i++ {
		tooMany = append(tooMany, fmt.Sprintf("tag-%d", i))
	}
	_, err = normalizeAndDeduplicateTags(tooMany)
	if err == nil || err.Code != "too_many_routing_tags" {
		t.Fatalf("expected too_many_routing_tags, got %v", err)
	}

	_, err = normalizeAndDeduplicateTags([]string{strings.Repeat("x", maxRoutingTagBytes+1)})
	if err == nil || err.Code != "routing_tag_too_long" {
		t.Fatalf("expected routing_tag_too_long, got %v", err)
	}
}

func TestApplyRoutingHints_RejectsPriorityZeroWithoutFloorOrDefault(t *testing.T) {
	s := &GatewayServer{cfg: config.Default()}

	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", nil)
	req.Header.Set("X-Gateway-Priority", "0")
	var ext *domain.GoRouteExtensions
	if err := s.applyRoutingHints(req, &domain.IdentityContext{OrgID: "org"}, &ext); err == nil || err.Code != "invalid_priority" {
		t.Fatalf("expected invalid_priority without a floor or default, got %v", err)
	}

	req = httptest.NewRequest(http.MethodPost, "/v1/chat/completions", nil)
	req.Header.Set("X-Gateway-Priority", "-10")
	ext = nil
	if err := s.applyRoutingHints(req, &domain.IdentityContext{OrgID: "org", KeyMinPriorityRank: 5}, &ext); err != nil {
		t.Fatalf("explicit floor must clamp instead of rejecting: %v", err)
	}
	if ext == nil || ext.Priority != 5 {
		t.Fatalf("expected priority clamped to key floor 5, got %+v", ext)
	}

	cfg := config.Default()
	cfg.Router.Scheduler.Enabled = true
	cfg.Router.Scheduler.DefaultPriority = 3
	s = &GatewayServer{cfg: cfg}
	req = httptest.NewRequest(http.MethodPost, "/v1/chat/completions", nil)
	req.Header.Set("X-Gateway-Priority", "0")
	ext = nil
	if err := s.applyRoutingHints(req, &domain.IdentityContext{OrgID: "org"}, &ext); err != nil {
		t.Fatalf("default priority should absorb an explicit zero: %v", err)
	}
	if ext == nil || ext.Priority != 3 {
		t.Fatalf("expected default priority 3, got %+v", ext)
	}
}

func TestApplyRoutingHints_HedgeHeaderRequiresOptIn(t *testing.T) {
	cfg := config.Default()
	s := &GatewayServer{cfg: cfg}
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", nil)
	req.Header.Set("X-Gateway-Hedge-After-Ms", "1")
	var ext *domain.GoRouteExtensions
	if err := s.applyRoutingHints(req, &domain.IdentityContext{OrgID: "org"}, &ext); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if ext != nil && ext.HedgeAfterMs != 0 {
		t.Fatalf("hedge header must be ignored without opt-in, got %d", ext.HedgeAfterMs)
	}

	cfg.Router.AllowClientHedgeOverride = true
	s = &GatewayServer{cfg: cfg}
	req = httptest.NewRequest(http.MethodPost, "/v1/chat/completions", nil)
	req.Header.Set("X-Gateway-Hedge-After-Ms", "1")
	ext = nil
	if err := s.applyRoutingHints(req, &domain.IdentityContext{OrgID: "org"}, &ext); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if ext == nil || ext.HedgeAfterMs != 1 {
		t.Fatalf("expected hedge override to be recorded for router clamping, got %+v", ext)
	}
}

func TestApplyRoutingHints_RejectsOversizedTagHeaders(t *testing.T) {
	s := &GatewayServer{cfg: config.Default()}
	var values []string
	for i := 0; i < maxRoutingTags+1; i++ {
		values = append(values, fmt.Sprintf("tag-%d", i))
	}
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", nil)
	req.Header.Set("X-Gateway-Tags", strings.Join(values, ","))
	var ext *domain.GoRouteExtensions
	err := s.applyRoutingHints(req, &domain.IdentityContext{OrgID: "org"}, &ext)
	if err == nil || err.Code != "too_many_routing_tags" {
		t.Fatalf("expected too_many_routing_tags, got %v", err)
	}
}
