package config_test

import (
	"strings"
	"testing"

	"github.com/goroute-ai/ai-gateway-go/internal/config"
)

var (
	testExtAdminKey      = "sk-gw-unit-test-admin-" + strings.Repeat("a", 16)
	testExtEncryptionKey = strings.Repeat("ab", 32)
)

func devConfig(env string) *config.Config {
	cfg := config.Default()
	cfg.Server.Environment = env
	cfg.Auth.MasterAdminKey = testExtAdminKey
	cfg.Auth.MasterEncryptionKey = testExtEncryptionKey
	if env != "development" && env != "test" {
		cfg.Auth.SessionSecret = strings.Repeat("Ss9$", 8)
	}
	return cfg
}

func setExtTestBootstrapEnv(t *testing.T) {
	t.Helper()
	t.Setenv("GATEWAY_MASTER_ADMIN_KEY", testExtAdminKey)
	t.Setenv("GATEWAY_MASTER_ENCRYPTION_KEY", testExtEncryptionKey)
}
