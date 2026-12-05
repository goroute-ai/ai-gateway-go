package config

import (
	"strings"
	"testing"
)

var (
	testSyntheticAdminKey      = "sk-gw-unit-test-admin-" + strings.Repeat("a", 16)
	testSyntheticEncryptionKey = strings.Repeat("ab", 32)
)

func testDefaultConfig(env string) *Config {
	cfg := Default()
	cfg.Server.Environment = env
	cfg.Auth.MasterAdminKey = testSyntheticAdminKey
	cfg.Auth.MasterEncryptionKey = testSyntheticEncryptionKey
	if env != "development" && env != "test" {
		cfg.Auth.SessionSecret = strings.Repeat("Ss9$", 8)
	}
	return cfg
}

func setTestBootstrapKeyEnv(t *testing.T) {
	t.Helper()
	t.Setenv("GATEWAY_MASTER_ADMIN_KEY", testSyntheticAdminKey)
	t.Setenv("GATEWAY_MASTER_ENCRYPTION_KEY", testSyntheticEncryptionKey)
}
