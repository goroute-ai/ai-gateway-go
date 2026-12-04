package server

import (
	"strings"
	"testing"

	"github.com/goroute-ai/ai-gateway-go/internal/config"
)

func TestSanitizeRuntimeConfigRedactsNewSettings(t *testing.T) {
	cfg := config.Default()
	cfg.Server.AdminStrictJSON = "enforce"
	cfg.A2A.TrustedCardJWKS = map[string]string{
		"agent": "https://user:super-secret-password@jwks.example.com/keys",
	}
	cfg.Storage.RedisTLS.Enabled = true
	cfg.Storage.AllowInsecureRedisTLS = true

	out := sanitizeRuntimeConfig(cfg)

	serverCfg, ok := out["server"].(map[string]any)
	if !ok {
		t.Fatal("expected sanitized server config")
	}
	if serverCfg["admin_strict_json"] != "enforce" {
		t.Fatalf("expected admin_strict_json to be surfaced, got %v", serverCfg["admin_strict_json"])
	}

	a2aCfg, ok := out["a2a"].(map[string]any)
	if !ok {
		t.Fatal("expected sanitized a2a config")
	}
	jwks, ok := a2aCfg["trusted_card_jwks"].(map[string]string)
	if !ok {
		t.Fatalf("expected trusted_card_jwks map, got %T", a2aCfg["trusted_card_jwks"])
	}
	if strings.Contains(jwks["agent"], "super-secret-password") {
		t.Fatalf("expected trusted_card_jwks password to be redacted, got %q", jwks["agent"])
	}

	storageCfg, ok := out["storage"].(map[string]any)
	if !ok {
		t.Fatal("expected sanitized storage config")
	}
	if storageCfg["allow_insecure_redis_tls"] != true {
		t.Fatalf("expected allow_insecure_redis_tls to be surfaced, got %v", storageCfg["allow_insecure_redis_tls"])
	}
	redisTLS, ok := storageCfg["redis_tls"].(map[string]any)
	if !ok || redisTLS["enabled"] != true {
		t.Fatalf("expected redis_tls.enabled to be surfaced, got %v", storageCfg["redis_tls"])
	}
}
