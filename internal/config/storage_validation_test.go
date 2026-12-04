package config

import (
	"strings"
	"testing"
)

func TestStrictStorageSelection(t *testing.T) {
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

func TestNonDevelopmentMemoryRequiresExplicitOverride(t *testing.T) {
	for _, environment := range []string{"staging", "production"} {
		cfg := Default()
		cfg.Server.Environment = environment
		cfg.Storage.Mode = "memory"
		if err := cfg.validateStorage(); err == nil {
			t.Fatalf("%s memory unexpectedly allowed", environment)
		}
		cfg.Storage.AllowUnsafeMemoryInProduction = true
		if err := cfg.validateStorage(); err != nil {
			t.Fatalf("%s explicit memory override rejected: %v", environment, err)
		}
	}
}

func TestProductionPostgresRequiresVerifiedTLS(t *testing.T) {
	t.Setenv("ENV", "")
	t.Setenv("GATEWAY_ENV", "")
	t.Setenv("PGSSLMODE", "")
	t.Setenv("PGSSLROOTCERT", "")
	t.Setenv("PGSERVICE", "")
	for _, tc := range []struct {
		name   string
		dsn    string
		env    string
		allow  bool
		accept bool
	}{
		{name: "omitted", dsn: "postgres://db.local/gateway"},
		{name: "disable", dsn: "host=db.local dbname=gateway sslmode=disable"},
		{name: "allow", dsn: "postgres://db.local/gateway?sslmode=allow"},
		{name: "prefer", dsn: "host=db.local dbname=gateway sslmode=prefer"},
		{name: "require", dsn: "postgres://db.local/gateway?sslmode=require"},
		{name: "verify certificate", dsn: "host=db.local dbname=gateway sslmode=verify-ca", accept: true},
		{name: "verify host", dsn: "postgres://db.local/gateway?sslmode=verify-full", accept: true},
		{name: "verify from environment", dsn: "postgres://db.local/gateway", env: "verify-full", accept: true},
		{name: "explicit DSN wins", dsn: "host=db.local dbname=gateway sslmode=disable", env: "verify-full"},
		{name: "explicit opt-out", dsn: "postgres://db.local/gateway?sslmode=disable", allow: true, accept: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("PGSSLMODE", tc.env)
			cfg := Default()
			cfg.Server.Environment = "production"
			cfg.Storage.Mode = "postgres"
			cfg.Storage.PostgresDSN = tc.dsn
			cfg.Storage.AllowInsecurePostgresTLS = tc.allow
			err := cfg.validateStorage()
			if (err == nil) != tc.accept {
				t.Fatalf("validate storage = %v, want success = %t", err, tc.accept)
			}
		})
	}
}
