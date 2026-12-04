package config_test

import (
	"testing"

	"github.com/goroute-ai/ai-gateway-go/internal/config"
)

func TestRetentionAndSummaryDefaults(t *testing.T) {
	cfg := config.Default()
	cfg.Server.Environment = "test"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("validate defaults: %v", err)
	}
	if cfg.FinOps.SpendLogRetentionDays != 90 {
		t.Fatalf("finops.spend_log_retention_days default = %d, want 90", cfg.FinOps.SpendLogRetentionDays)
	}
	if cfg.FinOps.MaxSummaryWindowDays != 90 {
		t.Fatalf("finops.max_summary_window_days default = %d, want 90", cfg.FinOps.MaxSummaryWindowDays)
	}
	if cfg.Audit.RetentionDays != 365 {
		t.Fatalf("audit.retention_days default = %d, want 365", cfg.Audit.RetentionDays)
	}
}

func TestRetentionSettingsAllowDisableAndRejectNegative(t *testing.T) {
	cfg := config.Default()
	cfg.Server.Environment = "test"
	cfg.FinOps.SpendLogRetentionDays = 0
	cfg.Audit.RetentionDays = 0
	if err := cfg.Validate(); err != nil {
		t.Fatalf("zero retention should disable pruning: %v", err)
	}

	cfg = config.Default()
	cfg.Server.Environment = "test"
	cfg.FinOps.SpendLogRetentionDays = -1
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected negative finops.spend_log_retention_days to be rejected")
	}

	cfg = config.Default()
	cfg.Server.Environment = "test"
	cfg.Audit.RetentionDays = -1
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected negative audit.retention_days to be rejected")
	}

	cfg = config.Default()
	cfg.Server.Environment = "test"
	cfg.FinOps.MaxSummaryWindowDays = -1
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected negative finops.max_summary_window_days to be rejected")
	}
}
