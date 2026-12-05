package gateway_test

import (
	"strings"
	"testing"

	"github.com/goroute-ai/ai-gateway-go/pkg/gateway"
)

func TestSDKValidatesPostgresOptionBeforeConnecting(t *testing.T) {
	_, err := gateway.New(gateway.WithPostgres("host=db.local sslmode=invalid"))
	if err == nil || !strings.Contains(err.Error(), "validate embedded gateway configuration") ||
		!strings.Contains(err.Error(), "storage.postgres_dsn") {
		t.Fatalf("embedded PostgreSQL validation error = %v", err)
	}
}

func TestSDKWithPostgresDefaultsToFailClosedProductionTLS(t *testing.T) {
	t.Setenv("GATEWAY_ENV", "")
	t.Setenv("ENV", "")
	_, err := gateway.New(
		gateway.WithSilentLogs(),
		gateway.WithPostgres("postgres://user:pass@db.local:5432/gateway?sslmode=disable"),
		gateway.WithMasterEncryptionKey(strings.Repeat("ab", 32)),
		gateway.WithSessionSecret("session-secret-"+strings.Repeat("b", 32)),
	)
	if err == nil || !strings.Contains(err.Error(), "verified PostgreSQL TLS") {
		t.Fatalf("expected WithPostgres without WithEnvironment to fail closed on sslmode=disable, got: %v", err)
	}
}

func TestSDKWithPostgresRequiresExplicitMasterEncryptionKeyEvenInDev(t *testing.T) {
	t.Setenv("GATEWAY_MASTER_ENCRYPTION_KEY", "")
	_, err := gateway.New(
		gateway.WithSilentLogs(),
		gateway.WithEnvironment("development"),
		gateway.WithPostgres("postgres://user:pass@127.0.0.1:5432/gateway?sslmode=disable"),
	)
	if err == nil || !strings.Contains(err.Error(), "auth.master_encryption_key") {
		t.Fatalf("expected WithPostgres without explicit encryption key to fail closed, got: %v", err)
	}
}

func TestSDKRejectsEmbeddedOnlySecurityOptionsWithRemote(t *testing.T) {
	for _, tc := range []struct {
		name string
		opt  gateway.Option
		want string
	}{
		{name: "WithEnvironment", opt: gateway.WithEnvironment("production"), want: "WithEnvironment"},
		{name: "WithMasterEncryptionKey", opt: gateway.WithMasterEncryptionKey(strings.Repeat("a", 64)), want: "WithMasterEncryptionKey"},
		{name: "WithSessionSecret", opt: gateway.WithSessionSecret(strings.Repeat("b", 40)), want: "WithSessionSecret"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := gateway.New(
				gateway.WithSilentLogs(),
				gateway.WithRemote("http://127.0.0.1:8080", "sk-gw-test"),
				tc.opt,
			)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected error mentioning %s, got: %v", tc.want, err)
			}
		})
	}
}
