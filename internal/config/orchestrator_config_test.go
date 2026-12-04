package config_test

import (
	"testing"

	"github.com/goroute-ai/ai-gateway-go/internal/config"
)

func TestOrchestratorMaxSpendMicrosEnvOverride(t *testing.T) {
	t.Setenv("GATEWAY_ENV", "test")
	t.Setenv("GATEWAY_ORCHESTRATOR_MAX_SPEND_MICROS", "750000")

	cfg, err := config.Load("")
	if err != nil {
		t.Fatalf("config.Load failed: %v", err)
	}
	if cfg.Orchestrator.MaxSpendMicros != 750000 {
		t.Fatalf("expected orchestrator.max_spend_micros 750000, got %d", cfg.Orchestrator.MaxSpendMicros)
	}
}

func TestOrchestratorMaxSpendMicrosRejectsNegative(t *testing.T) {
	cfg := config.Default()
	cfg.Server.Environment = "test"
	cfg.Orchestrator.MaxSpendMicros = -1

	if err := cfg.Validate(); err == nil {
		t.Fatal("expected error for negative orchestrator.max_spend_micros")
	}
}

func TestOrchestratorMaxSpendMicrosDefaultsUnlimited(t *testing.T) {
	cfg := config.Default()
	if cfg.Orchestrator.MaxSpendMicros != 0 {
		t.Fatalf("expected default orchestrator.max_spend_micros 0, got %d", cfg.Orchestrator.MaxSpendMicros)
	}
}
