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
