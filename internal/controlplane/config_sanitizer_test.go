package controlplane_test

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/controlplane"
)

// nonSecretSensitiveNameAllowlist documents string/slice/map fields whose names
// contain a sensitive substring (key/secret/dsn/pass/token/credential) but hold
// non-secret metadata, endpoint URLs, or local TLS file paths.
var nonSecretSensitiveNameAllowlist = map[string]string{
	"Config.Server.GRPCTLSKeyFile":                "filesystem path to TLS key file, not key material",
	"Config.Storage.RedisTLS.KeyFile":             "filesystem path to Redis client TLS key file",
	"Config.Storage.RDSIAM.WebIdentityFile":       "filesystem path to OIDC web identity token file",
	"Config.Cache.RedisTLSKeyFile":                "filesystem path to Redis cache TLS key file",
	"Config.Auth.CustomAPIKeyHeader":              "HTTP header name used to read API keys (e.g. X-API-Key)",
	"Config.Auth.SSOProviders[].TokenEndpoint":    "public OIDC OAuth2 token endpoint URL",
	"Config.Auth.Introspection.TokenInfoEndpoint": "OAuth2 token introspection/userinfo endpoint URL",
	"Config.A2A.SigningKeyID":                     "public JWS signing key identifier (kid)",
}

var sensitiveFieldSubstrings = []string{"key", "secret", "dsn", "pass", "token", "credential", "auth_header"}

func TestConfigSensitiveFieldsHaveRedactTags(t *testing.T) {
	visited := make(map[reflect.Type]bool)
	auditStructRedactTags(t, reflect.TypeFor[config.Config](), "Config", visited)
}

func auditStructRedactTags(t *testing.T, rt reflect.Type, path string, visited map[reflect.Type]bool) {
	t.Helper()
	rt = derefType(rt)
	if rt.Kind() != reflect.Struct || visited[rt] {
		return
	}
	visited[rt] = true
	defer delete(visited, rt)

	for sf := range rt.Fields() {
		if !sf.IsExported() {
			continue
		}
		fieldPath := path + "." + sf.Name
		auditFieldRedactTag(t, sf, fieldPath)
		descendFieldType(t, derefType(sf.Type), fieldPath, visited)
	}
}

func derefType(rt reflect.Type) reflect.Type {
	for rt.Kind() == reflect.Pointer {
		rt = rt.Elem()
	}
	return rt
}

func auditFieldRedactTag(t *testing.T, sf reflect.StructField, fieldPath string) {
	t.Helper()
	redactTag := sf.Tag.Get("redact")
	if redactTag != "" && redactTag != "secret" && redactTag != "url" && redactTag != "omit" {
		t.Errorf("%s has unsupported redact tag %q (allowed: secret, url, omit)", fieldPath, redactTag)
	}
	ft := derefType(sf.Type)
	if isAuditableStringSliceOrMap(ft) && looksSensitiveField(sf) && redactTag == "" {
		if _, allowed := nonSecretSensitiveNameAllowlist[fieldPath]; !allowed {
			t.Errorf("sensitive config field %s (type %s, yaml=%q) lacks a redact:\"secret|url|omit\" tag", fieldPath, sf.Type, sf.Tag.Get("yaml"))
		}
	}
}

func descendFieldType(t *testing.T, ft reflect.Type, fieldPath string, visited map[reflect.Type]bool) {
	t.Helper()
	ft = derefType(ft)
	switch ft.Kind() {
	case reflect.Struct:
		if ft != reflect.TypeFor[time.Duration]() && ft != reflect.TypeFor[time.Time]() {
			auditStructRedactTags(t, ft, fieldPath, visited)
		}
	case reflect.Slice:
		descendFieldType(t, derefType(ft.Elem()), fieldPath+"[]", visited)
	case reflect.Map:
		descendFieldType(t, derefType(ft.Elem()), fieldPath+"{}", visited)
	}
}

func isAuditableStringSliceOrMap(ft reflect.Type) bool {
	switch ft.Kind() {
	case reflect.String, reflect.Slice, reflect.Map:
		return true
	default:
		return false
	}
}

func looksSensitiveField(sf reflect.StructField) bool {
	nameLower := strings.ToLower(sf.Name)
	yamlLower := strings.ToLower(sf.Tag.Get("yaml"))
	for _, sub := range sensitiveFieldSubstrings {
		if strings.Contains(nameLower, sub) || strings.Contains(yamlLower, sub) {
			return true
		}
	}
	return false
}

func TestSanitizeRuntimeConfigSnapshotAndZeroLeakage(t *testing.T) {
	cfg := config.Default()
	// Populate synthetic sentinel values across every sensitive/redacted field.
	sentinels := []string{
		"SENTINEL_MASTER_ADMIN",
		"SENTINEL_MASTER_ENC",
		"SENTINEL_PREV_ENC_1",
		"SENTINEL_PREV_ENC_2",
		"SENTINEL_DEFAULT_VK",
		"SENTINEL_ROT_TOKEN",
		"SENTINEL_ROT_URL_PASS",
		"SENTINEL_SINK_TOKEN",
		"SENTINEL_SINK_ADDR_PASS",
		"SENTINEL_SESSION_SEC",
		"SENTINEL_SSO_SECRET",
		"SENTINEL_INTROSPECT_SECRET",
		"SENTINEL_EXT_AUTH_HDR",
		"SENTINEL_EXT_AUTH_HMAC",
		"SENTINEL_EXT_AUTH_URL_PASS",
		"SENTINEL_SIEM_SECRET",
		"SENTINEL_SIEM_HDR",
		"SENTINEL_SIEM_URL_PASS",
		"SENTINEL_PG_PASS",
		"SENTINEL_REDIS_PASS",
		"SENTINEL_REDIS_URL_PASS",
		"SENTINEL_REDIS_NODE_PASS",
		"SENTINEL_RDS_AK",
		"SENTINEL_RDS_SK",
		"SENTINEL_RDS_ST",
		"SENTINEL_CACHE_REDIS_PASS",
		"SENTINEL_CACHE_URL_PASS",
		"SENTINEL_PROXY_PASS",
		"SENTINEL_MODEL_KEY",
		"SENTINEL_MODEL_BASE_PASS",
		"SENTINEL_MODEL_HDR",
		"SENTINEL_MCP_CACHE_SEC",
		"SENTINEL_A2A_JWKS_PASS",
		"SENTINEL_OTEL_BASE_PASS",
		"SENTINEL_OTEL_BASE_HDR",
		"SENTINEL_OTEL_TRACES_PASS",
		"SENTINEL_OTEL_TRACES_HDR",
		"SENTINEL_OTEL_METRICS_PASS",
		"SENTINEL_OTEL_METRICS_HDR",
		"SENTINEL_OTEL_LOGS_PASS",
		"SENTINEL_OTEL_LOGS_HDR",
		"SENTINEL_GUARDRAIL_SEC",
		"SENTINEL_GUARDRAIL_CFG",
		"SENTINEL_FINOPS_WEBHOOK_PASS",
		"SENTINEL_LEGACY_DB_PASS",
		"SENTINEL_LEGACY_REDIS_PASS",
	}

	cfg.Auth.MasterAdminKey = "SENTINEL_MASTER_ADMIN"
	cfg.Auth.MasterEncryptionKey = "SENTINEL_MASTER_ENC"
	cfg.Auth.PreviousMasterEncryptionKeys = []string{"SENTINEL_PREV_ENC_1", "SENTINEL_PREV_ENC_2"}
	cfg.Auth.DefaultVirtualKey = "SENTINEL_DEFAULT_VK"
	cfg.Auth.KeyRotationDeliveryURL = "https://user:SENTINEL_ROT_URL_PASS@hooks.example.com/rot?tok=secret"
	cfg.Auth.KeyRotationDeliveryToken = "SENTINEL_ROT_TOKEN"
	cfg.Auth.KeyRotationSink = config.KeyRotationSinkConfig{
		Driver:     "vault_kv2",
		Address:    "https://vault:SENTINEL_SINK_ADDR_PASS@vault.example.com:8200",
		Mount:      "secret",
		PathPrefix: "goroute/vk",
		Token:      "SENTINEL_SINK_TOKEN",
	}
	cfg.Auth.SessionSecret = "SENTINEL_SESSION_SEC"
	cfg.Auth.SSOProviders = []config.SSOProviderConfig{{
		ID:           "okta",
		ClientID:     "cid",
		ClientSecret: "SENTINEL_SSO_SECRET",
	}}
	cfg.Auth.Introspection.ClientSecret = "SENTINEL_INTROSPECT_SECRET"
	cfg.Auth.ExternalAuthorizer = config.ExternalAuthorizerConfig{
		Enabled:    true,
		URL:        "https://u:SENTINEL_EXT_AUTH_URL_PASS@opa.example.com/v1/allow",
		AuthHeader: "Bearer SENTINEL_EXT_AUTH_HDR",
		HMACSecret: "SENTINEL_EXT_AUTH_HMAC",
	}
	cfg.Audit.SIEMWebhook = config.AuditSIEMWebhookConfig{
		Enabled:    true,
		URL:        "https://u:SENTINEL_SIEM_URL_PASS@siem.example.com/ingest",
		Secret:     "SENTINEL_SIEM_SECRET",
		AuthHeader: "Bearer SENTINEL_SIEM_HDR",
	}
	cfg.Storage.PostgresDSN = "postgres://admin:SENTINEL_PG_PASS@db.example.com:5432/gw?sslmode=require"
	cfg.Storage.RedisPass = "SENTINEL_REDIS_PASS"
	cfg.Storage.RedisAddr = "rediss://default:SENTINEL_REDIS_URL_PASS@redis.example.com:6379"
	cfg.Storage.RedisAddrs = []string{"rediss://default:SENTINEL_REDIS_NODE_PASS@node1.example.com:6379"}
	cfg.Storage.RDSIAM = config.RDSIAMConfig{
		Enabled:         true,
		AccessKeyID:     "SENTINEL_RDS_AK",
		SecretAccessKey: "SENTINEL_RDS_SK",
		SessionToken:    "SENTINEL_RDS_ST",
	}
	cfg.Cache.RedisPass = "SENTINEL_CACHE_REDIS_PASS"
	cfg.Cache.RedisAddr = "rediss://default:SENTINEL_CACHE_URL_PASS@cache.example.com:6379"
	cfg.Security.Network.OutboundSSRF.EgressProxyURL = "http://puser:SENTINEL_PROXY_PASS@proxy.example.com:3128"
	cfg.ModelList = []config.ModelListEntry{{
		ModelName: "fast",
		ModelParams: config.ModelParams{
			Model:   "openai/gpt-4o-mini",
			APIKey:  "SENTINEL_MODEL_KEY",
			APIBase: "https://u:SENTINEL_MODEL_BASE_PASS@api.example.com/v1",
			Headers: map[string]string{"X-Custom": "SENTINEL_MODEL_HDR"},
		},
	}}
	cfg.MCP.CacheKeySecret = "SENTINEL_MCP_CACHE_SEC"
	cfg.A2A.TrustedCardJWKS = map[string]string{"agent": "https://u:SENTINEL_A2A_JWKS_PASS@jwks.example.com/keys"}
	cfg.OTel = config.OTelConfig{
		Enabled:     true,
		Endpoint:    "https://u:SENTINEL_OTEL_BASE_PASS@otel.example.com",
		ServiceName: "goroute-test",
		Headers:     map[string]string{"Authorization": "SENTINEL_OTEL_BASE_HDR"},
		Traces: config.OTelTracesConfig{
			Endpoint: "https://u:SENTINEL_OTEL_TRACES_PASS@otel.example.com/v1/traces",
			Headers:  map[string]string{"X-Traces": "SENTINEL_OTEL_TRACES_HDR"},
		},
		Metrics: config.OTelMetricsConfig{
			Endpoint: "https://u:SENTINEL_OTEL_METRICS_PASS@otel.example.com/v1/metrics",
			Headers:  map[string]string{"X-Metrics": "SENTINEL_OTEL_METRICS_HDR"},
		},
		Logs: config.OTelLogsConfig{
			Endpoint: "https://u:SENTINEL_OTEL_LOGS_PASS@otel.example.com/v1/logs",
			Headers:  map[string]string{"X-Logs": "SENTINEL_OTEL_LOGS_HDR"},
		},
	}
	cfg.Guardrails.Definitions = []config.GuardrailDefinitionConfig{{
		Name:     "ext-guard",
		Provider: "webhook",
		Config:   map[string]any{"internal": "SENTINEL_GUARDRAIL_CFG"},
		Secrets:  map[string]any{"api_key": "SENTINEL_GUARDRAIL_SEC"},
	}}
	cfg.FinOps.SoftBudgetWebhookURL = "https://u:SENTINEL_FINOPS_WEBHOOK_PASS@hooks.example.com/budget"
	cfg.Database = &config.LegacyDatabaseConfig{DSN: "postgres://u:SENTINEL_LEGACY_DB_PASS@db/gw"}
	cfg.Redis = &config.LegacyRedisConfig{URL: "redis://u:SENTINEL_LEGACY_REDIS_PASS@redis:6379"}

	out := controlplane.SanitizeRuntimeConfig(cfg)
	rawBytes, err := json.Marshal(out)
	if err != nil {
		t.Fatalf("json.Marshal(SanitizeRuntimeConfig) failed: %v", err)
	}
	rawJSON := string(rawBytes)

	for _, sentinel := range sentinels {
		if strings.Contains(rawJSON, sentinel) {
			t.Errorf("SanitizeRuntimeConfig leaked sentinel %q in JSON output", sentinel)
		}
	}

	assertSanitizedConfigShape(t, out)
}

func assertSanitizedConfigShape(t *testing.T, out map[string]any) {
	t.Helper()
	requiredSections := []string{
		"server", "logging", "otel", "health", "tracing", "security",
		"storage", "auth", "audit", "router", "rate_limit", "finops",
		"discovery", "cache", "guardrails", "mcp", "a2a", "providers", "model_list",
	}
	for _, sec := range requiredSections {
		if _, ok := out[sec]; !ok {
			t.Errorf("missing expected top-level section %q", sec)
		}
	}
	if _, hasLegacyDB := out["database"]; hasLegacyDB {
		t.Error("expected legacy database block to be omitted")
	}
	if _, hasLegacyRedis := out["redis"]; hasLegacyRedis {
		t.Error("expected legacy redis block to be omitted")
	}

	authMap := out["auth"].(map[string]any)
	if authMap["previous_master_encryption_keys_cnt"] != 2 {
		t.Errorf("previous_master_encryption_keys_cnt = %v, want 2", authMap["previous_master_encryption_keys_cnt"])
	}
	if _, hasRawPrev := authMap["previous_master_encryption_keys"]; hasRawPrev {
		t.Error("previous_master_encryption_keys must be omitted from sanitized output")
	}
	if authMap["master_admin_key"] != "[REDACTED]" {
		t.Errorf("master_admin_key = %v, want [REDACTED]", authMap["master_admin_key"])
	}

	secMap := out["security"].(map[string]any)
	if _, hasOutbound := secMap["outbound_ssrf"].(map[string]any); !hasOutbound {
		t.Error("expected security.outbound_ssrf to be lifted to top of security section")
	}
	if _, hasInbound := secMap["inbound_caller"].(map[string]any); !hasInbound {
		t.Error("expected security.inbound_caller to be lifted to top of security section")
	}

	grDefs := out["guardrails"].(map[string]any)["definitions"].([]map[string]any)
	if len(grDefs) != 1 || grDefs[0]["has_secrets"] != true || grDefs[0]["enabled"] != true {
		t.Fatalf("unexpected guardrails.definitions[0]: %+v", grDefs)
	}
	if _, hasRawSecrets := grDefs[0]["secrets"]; hasRawSecrets {
		t.Error("guardrails definition secrets must be omitted")
	}

	jwks, ok := out["a2a"].(map[string]any)["trusted_card_jwks"].(map[string]string)
	if !ok || !strings.Contains(jwks["agent"], "REDACTED@jwks.example.com") {
		t.Fatalf("unexpected a2a.trusted_card_jwks: %#v", out["a2a"].(map[string]any)["trusted_card_jwks"])
	}

	otelMap := out["otel"].(map[string]any)
	if otelMap["traces"].(map[string]any)["enabled"] != true {
		t.Error("expected otel.traces.enabled == true")
	}
	if otelMap["logs"].(map[string]any)["min_level"] == "" {
		t.Error("expected otel.logs.min_level to be populated")
	}
}

func TestSanitizeStructNestedContainersAndPointers(t *testing.T) {
	type nestedSecretStruct struct {
		Name      string  `yaml:"name"`
		Secret    string  `yaml:"secret" redact:"secret"`
		URL       string  `yaml:"url" redact:"url"`
		Omitted   string  `yaml:"omitted" redact:"omit"`
		PtrSecret *string `yaml:"ptr_secret" redact:"secret"`
		PtrURL    *string `yaml:"ptr_url" redact:"url"`
		NilPtrURL *string `yaml:"nil_ptr_url" redact:"url"`
		NilPtrSec *string `yaml:"nil_ptr_sec" redact:"secret"`
	}
	type containerStruct struct {
		ByValueMap   map[string]nestedSecretStruct  `yaml:"by_value_map"`
		ByPtrMap     map[string]*nestedSecretStruct `yaml:"by_ptr_map"`
		NilMap       map[string]nestedSecretStruct  `yaml:"nil_map"`
		NestedSlices [][]nestedSecretStruct         `yaml:"nested_slices"`
		Durations    []time.Duration                `yaml:"durations"`
	}

	ptrSec := "SENTINEL_PTR_SECRET"
	ptrURL := "https://user:SENTINEL_PTR_URL_PASS@ptr.example.com/path?token=leaked"
	sample := nestedSecretStruct{
		Name:      "ok",
		Secret:    "SENTINEL_NESTED_SECRET",
		URL:       "https://user:SENTINEL_NESTED_URL_PASS@nested.example.com/api?k=v",
		Omitted:   "SENTINEL_NESTED_OMIT",
		PtrSecret: &ptrSec,
		PtrURL:    &ptrURL,
	}

	in := containerStruct{
		ByValueMap:   map[string]nestedSecretStruct{"a": sample},
		ByPtrMap:     map[string]*nestedSecretStruct{"b": &sample, "nil": nil},
		NestedSlices: [][]nestedSecretStruct{{sample}},
		Durations:    []time.Duration{5 * time.Second, 250 * time.Millisecond},
	}

	out := controlplane.SanitizeStruct(in)
	rawBytes, err := json.Marshal(out)
	if err != nil {
		t.Fatalf("json.Marshal failed: %v", err)
	}
	rawJSON := string(rawBytes)
	for _, sentinel := range []string{
		"SENTINEL_PTR_SECRET",
		"SENTINEL_PTR_URL_PASS",
		"SENTINEL_NESTED_SECRET",
		"SENTINEL_NESTED_URL_PASS",
		"SENTINEL_NESTED_OMIT",
	} {
		if strings.Contains(rawJSON, sentinel) {
			t.Errorf("SanitizeStruct leaked nested sentinel %q in %s", sentinel, rawJSON)
		}
	}

	if out["nil_map"] != nil {
		t.Errorf("expected nil_map to remain nil, got %#v", out["nil_map"])
	}
	assertSanitizedNestedEntry(t, out["by_value_map"].(map[string]any)["a"].(map[string]any))
	assertSanitizedNestedEntry(t, out["by_ptr_map"].(map[string]any)["b"].(map[string]any))
	if out["by_ptr_map"].(map[string]any)["nil"] != nil {
		t.Errorf("expected nil pointer map entry to remain nil")
	}
	innerSlice := out["nested_slices"].([]any)[0].([]map[string]any)
	assertSanitizedNestedEntry(t, innerSlice[0])

	durs, ok := out["durations"].([]string)
	if !ok || len(durs) != 2 || durs[0] != "5s" || durs[1] != "250ms" {
		t.Errorf("expected formatted []time.Duration [5s 250ms], got %#v", out["durations"])
	}
}

func assertSanitizedNestedEntry(t *testing.T, m map[string]any) {
	t.Helper()
	if m["secret"] != "[REDACTED]" || m["ptr_secret"] != "[REDACTED]" {
		t.Errorf("expected redacted secrets, got secret=%v ptr_secret=%v", m["secret"], m["ptr_secret"])
	}
	if m["url"] != "https://REDACTED@nested.example.com/api" {
		t.Errorf("unexpected redacted url: %v", m["url"])
	}
	if m["ptr_url"] != "https://REDACTED@ptr.example.com/path" {
		t.Errorf("unexpected redacted ptr_url: %v", m["ptr_url"])
	}
	if _, hasOmitted := m["omitted"]; hasOmitted {
		t.Errorf("expected omitted field to be excluded")
	}
}
