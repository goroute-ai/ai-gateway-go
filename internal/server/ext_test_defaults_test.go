package server_test

import (
	"strings"

	"github.com/goroute-ai/ai-gateway-go/internal/config"
)

var (
	testExtServerAdminKey      = "sk-gw-server-unit-test-" + strings.Repeat("a", 16)
	testExtServerEncryptionKey = strings.Repeat("ab", 32)
)

func defaultTestConfig() *config.Config {
	cfg := config.Default()
	cfg.Auth.MasterAdminKey = testExtServerAdminKey
	cfg.Auth.MasterEncryptionKey = testExtServerEncryptionKey
	return cfg
}
