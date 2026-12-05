package server

import (
	"strings"

	"github.com/goroute-ai/ai-gateway-go/internal/config"
)

var (
	testServerAdminKey      = "sk-gw-server-unit-test-" + strings.Repeat("a", 16)
	testServerEncryptionKey = strings.Repeat("ab", 32)
)

func defaultTestConfig() *config.Config {
	cfg := config.Default()
	cfg.Auth.MasterAdminKey = testServerAdminKey
	cfg.Auth.MasterEncryptionKey = testServerEncryptionKey
	return cfg
}
