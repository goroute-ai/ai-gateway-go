package config

import (
	"strings"
	"testing"
)

func TestAuditM22StrictStorageSelection(t *testing.T) {
	for _, mode := range []string{"", "postgress", "PostgreSQL", "MEMORY", "sqlite"} {
		cfg := Default()
		cfg.Storage.Mode = mode
		if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "storage.mode") {
			t.Errorf("mode %q validation error=%v", mode, err)
		}
	}
	cfg := Default()
	cfg.Server.Environment = "development"
	cfg.Storage.Mode = "memory"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("development memory must remain valid: %v", err)
	}
	cfg = Default()
	cfg.Storage.Mode = "postgres"
	cfg.Storage.PostgresDSN = ""
	if err := cfg.Validate(); err == nil {
		t.Fatal("postgres without DSN must fail")
	}
}

func TestAuditM22NonDevelopmentMemoryRequiresExplicitOverride(t *testing.T) {
	for _, environment := range []string{"staging", "production"} {
		cfg := Default()
		cfg.Server.Environment = environment
		cfg.Storage.Mode = "memory"
		if err := cfg.validateStorage(); err == nil {
			t.Fatalf("%s memory unexpectedly allowed", environment)
		}
		cfg.Storage.AllowUnsafeMemory = true
		if err := cfg.validateStorage(); err != nil {
			t.Fatalf("%s explicit memory override rejected: %v", environment, err)
		}
	}
}
