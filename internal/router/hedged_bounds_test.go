package router

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
)

func TestValidateCommaSeparatedModels_BoundsAndDeduplicates(t *testing.T) {
	var many []string
	for i := 0; i < 50; i++ {
		many = append(many, fmt.Sprintf("alias-%d", i))
	}
	_, err := ValidateCommaSeparatedModels(strings.Join(many, ","), 8)
	if err == nil {
		t.Fatal("expected oversized alias list to be rejected")
	}
	gwErr, ok := errors.AsType[*domain.GatewayError](err)
	if !ok || gwErr.Code != "too_many_model_aliases" {
		t.Fatalf("expected too_many_model_aliases, got %v", err)
	}

	aliases, err := ValidateCommaSeparatedModels("fast, FAST ,fast,backup", 8)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(aliases) != 2 || aliases[0] != "fast" || aliases[1] != "backup" {
		t.Fatalf("expected case-insensitive dedupe [fast backup], got %v", aliases)
	}

	long := strings.Repeat("m", maxCommaSeparatedModelBytes+1)
	_, err = ValidateCommaSeparatedModels(long, 8)
	if err == nil {
		t.Fatal("expected oversized model string to be rejected")
	}
	if gwErr, ok := errors.AsType[*domain.GatewayError](err); !ok || gwErr.Code != "model_too_long" {
		t.Fatalf("expected model_too_long, got %v", err)
	}
}

func TestBuildHedgeConfig_GatesAndClampsClientOverride(t *testing.T) {
	req := &domain.CanonicalChatRequest{
		Model:             "fast,backup",
		GoRouteExtensions: &domain.GoRouteExtensions{HedgeAfterMs: 1},
	}

	blocked := &ReliabilityManager{cfg: config.RouterConfig{
		HedgeDelayMs:             100,
		MaxHedgeConcurrency:      2,
		AllowClientHedgeOverride: false,
		MinHedgeDelayMs:          250,
	}}
	if got := blocked.buildHedgeConfig(req); got.StaggerDelay != 100*time.Millisecond {
		t.Fatalf("client override must be ignored without opt-in, got %s", got.StaggerDelay)
	}

	allowed := &ReliabilityManager{cfg: config.RouterConfig{
		HedgeDelayMs:             100,
		MaxHedgeConcurrency:      2,
		AllowClientHedgeOverride: true,
		MinHedgeDelayMs:          250,
	}}
	if got := allowed.buildHedgeConfig(req); got.StaggerDelay != 250*time.Millisecond {
		t.Fatalf("client override must clamp to the floor, got %s", got.StaggerDelay)
	}
}
