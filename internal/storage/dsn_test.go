package storage

import "testing"

func TestValidatePostgresDSN(t *testing.T) {
	t.Setenv("PGSSLMODE", "")
	t.Setenv("PGSSLROOTCERT", "")
	t.Setenv("PGSERVICE", "")

	cases := []struct {
		name               string
		dsn                string
		pgSSLMode          string
		requireVerifiedTLS bool
		wantOK             bool
	}{
		{name: "empty dsn rejected", dsn: "", requireVerifiedTLS: false, wantOK: false},
		{name: "malformed dsn rejected", dsn: "://bad", requireVerifiedTLS: false, wantOK: false},
		{name: "dev disable allowed", dsn: "postgres://db.local/gateway?sslmode=disable", requireVerifiedTLS: false, wantOK: true},
		{name: "prod omitted rejected", dsn: "postgres://db.local/gateway", requireVerifiedTLS: true, wantOK: false},
		{name: "prod disable rejected", dsn: "host=db.local dbname=gateway sslmode=disable", requireVerifiedTLS: true, wantOK: false},
		{name: "prod require rejected", dsn: "postgres://db.local/gateway?sslmode=require", requireVerifiedTLS: true, wantOK: false},
		{name: "prod verify-ca allowed", dsn: "host=db.local dbname=gateway sslmode=verify-ca", requireVerifiedTLS: true, wantOK: true},
		{name: "prod verify-full allowed", dsn: "postgres://db.local/gateway?sslmode=verify-full", requireVerifiedTLS: true, wantOK: true},
		{name: "prod env verify-full allowed", dsn: "postgres://db.local/gateway", pgSSLMode: "verify-full", requireVerifiedTLS: true, wantOK: true},
		{name: "prod explicit dsn wins over env", dsn: "host=db.local dbname=gateway sslmode=disable", pgSSLMode: "verify-full", requireVerifiedTLS: true, wantOK: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("PGSSLMODE", tc.pgSSLMode)
			err := ValidatePostgresDSN(tc.dsn, tc.requireVerifiedTLS)
			if (err == nil) != tc.wantOK {
				t.Fatalf("ValidatePostgresDSN(%q, %t) = %v, want ok=%t", tc.dsn, tc.requireVerifiedTLS, err, tc.wantOK)
			}
		})
	}
}
