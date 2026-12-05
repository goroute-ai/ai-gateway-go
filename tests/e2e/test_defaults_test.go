package e2e_test

import (
	"strings"

	"github.com/goroute-ai/ai-gateway-go/internal/config"
)

var (
	testE2EAdminKey      = "sk-gw-e2e-test-admin-" + strings.Repeat("a", 16)
	testE2EEncryptionKey = strings.Repeat("ab", 32)
)

func defaultE2ETestConfig() *config.Config {
	cfg := config.Default()
	cfg.Auth.MasterAdminKey = testE2EAdminKey
	cfg.Auth.MasterEncryptionKey = testE2EEncryptionKey
	return cfg
}
