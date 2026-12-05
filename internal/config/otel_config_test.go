package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestOTelConfigLegacyTracingAliasAndEnvOverrides(t *testing.T) {
	setTestBootstrapKeyEnv(t)
	t.Setenv("TEST_OTEL_TOKEN", "resolved-otel-secret")
	t.Setenv("TEST_SIEM_SECRET", "resolved-siem-secret")

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	yamlBody := `
server:
  environment: "development"
tracing:
  enabled: true
  otlp_endpoint: "https://collector.example.com:4318/v1/traces"
  service_name: "legacy-gateway"
  headers:
    Authorization: "os.environ/TEST_OTEL_TOKEN"
audit:
  siem_webhook:
    enabled: true
    url: "https://siem.example.com/events"
    secret: "os.environ/TEST_SIEM_SECRET"
`
	if err := os.WriteFile(cfgPath, []byte(yamlBody), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	cfg, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.OTel.Enabled || !cfg.OTel.TracesEnabled() || !cfg.OTel.MetricsEnabled() || cfg.OTel.LogsEnabled() {
		t.Fatalf("unexpected OTel flags: %+v", cfg.OTel)
	}
	if cfg.OTel.ServiceName != "legacy-gateway" {
		t.Fatalf("expected service_name legacy-gateway, got %q", cfg.OTel.ServiceName)
	}
	if cfg.OTel.Headers["Authorization"] != "resolved-otel-secret" {
		t.Fatalf("expected resolved OTel header, got %q", cfg.OTel.Headers["Authorization"])
	}
	if cfg.OTel.ResolvedMetricsEndpoint() != "https://collector.example.com:4318/v1/metrics" {
		t.Fatalf("unexpected metrics endpoint: %q", cfg.OTel.ResolvedMetricsEndpoint())
	}
	if cfg.Audit.SIEMWebhook.Secret != "resolved-siem-secret" {
		t.Fatalf("expected resolved SIEM secret, got %q", cfg.Audit.SIEMWebhook.Secret)
	}

	// Standard OTEL_* + GATEWAY_OTEL_* + GATEWAY_HEALTH_PROBE_* overrides
	t.Setenv("GATEWAY_ENV", "development")
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "https://otel-env.example.com:4318")
	t.Setenv("OTEL_METRIC_EXPORT_INTERVAL", "15000")
	t.Setenv("GATEWAY_OTEL_ENABLED", "true")
	t.Setenv("GATEWAY_OTEL_LOGS_ENABLED", "true")
	t.Setenv("GATEWAY_OTEL_TRACES_SAMPLER", "traceidratio")
	t.Setenv("GATEWAY_OTEL_TRACES_SAMPLER_ARG", "0.5")
	t.Setenv("GATEWAY_HEALTH_PROBE_ENABLED", "false")
	t.Setenv("GATEWAY_HEALTH_PROBE_INTERVAL", "30s")

	cfgEnv, err := Load("")
	if err != nil {
		t.Fatalf("Load env: %v", err)
	}
	if !cfgEnv.OTel.LogsEnabled() || cfgEnv.OTel.Metrics.ExportInterval != 15*time.Second {
		t.Fatalf("unexpected env OTel config: %+v", cfgEnv.OTel)
	}
	if cfgEnv.OTel.ResolvedLogsEndpoint() != "https://otel-env.example.com:4318/v1/logs" {
		t.Fatalf("unexpected logs endpoint: %q", cfgEnv.OTel.ResolvedLogsEndpoint())
	}
	if cfgEnv.Health.IsProbeEnabled() || cfgEnv.Health.ProbeInterval != 30*time.Second {
		t.Fatalf("unexpected health probe config: %+v", cfgEnv.Health)
	}
}

func TestOTelConfigRejectsUnresolvedHeaderAndInvalidSampler(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "bad-otel.yaml")
	if err := os.WriteFile(cfgPath, []byte(`
server:
  environment: "development"
otel:
  enabled: true
  endpoint: "https://collector.example.com:4318"
  headers:
    Authorization: "os.environ/MISSING_OTEL_TOKEN_FOR_TEST"
`), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	if _, err := Load(cfgPath); err == nil {
		t.Fatal("expected Load to fail closed on unresolved os.environ/ in otel.headers")
	}

	cfg2 := Default()
	cfg2.OTel.Traces.Sampler = "bogus_sampler"
	if err := cfg2.Validate(); err == nil {
		t.Fatal("expected invalid otel.traces.sampler to fail validation")
	}
}

func TestOTelStandardEnvVarsAndLogsDefault(t *testing.T) {
	setTestBootstrapKeyEnv(t)
	t.Setenv("GATEWAY_ENV", "development")
	t.Setenv("GATEWAY_OTEL_ENABLED", "true")
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "https://otel.example.com:4318")
	t.Setenv("OTEL_EXPORTER_OTLP_HEADERS", "Authorization=Bearer%20tok%2B1,X-Team=core%20ai")
	t.Setenv("OTEL_EXPORTER_OTLP_TRACES_HEADERS", "X-Signal=traces")
	t.Setenv("OTEL_EXPORTER_OTLP_TIMEOUT", "5000")
	t.Setenv("OTEL_EXPORTER_OTLP_LOGS_TIMEOUT", "2500")
	t.Setenv("OTEL_EXPORTER_OTLP_COMPRESSION", "none")
	t.Setenv("GATEWAY_OTEL_LOGS_MIN_LEVEL", "warn")
	t.Setenv("GATEWAY_OTEL_LOGS_SAMPLE_RATIO", "0.25")

	cfg, err := Load("")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.OTel.LogsEnabled() {
		t.Fatal("expected otel.logs.enabled to default true when otel.enabled is true")
	}
	if cfg.OTel.Headers["Authorization"] != "Bearer tok+1" {
		t.Fatalf("expected percent-decoded header preserving '+', got %q", cfg.OTel.Headers["Authorization"])
	}
	if cfg.OTel.Headers["X-Team"] != "core ai" {
		t.Fatalf("expected percent-decoded X-Team header, got %q", cfg.OTel.Headers["X-Team"])
	}
	merged := cfg.OTel.ResolvedHeaders(cfg.OTel.Traces.Headers)
	if merged["X-Signal"] != "traces" || merged["Authorization"] != "Bearer tok+1" {
		t.Fatalf("unexpected merged trace headers: %+v", merged)
	}
	if cfg.OTel.ResolvedTimeout(0) != 5*time.Second || cfg.OTel.ResolvedTimeout(cfg.OTel.Logs.Timeout) != 2500*time.Millisecond {
		t.Fatalf("unexpected resolved OTLP timeouts: base=%v logs=%v", cfg.OTel.Timeout, cfg.OTel.Logs.Timeout)
	}
	if cfg.OTel.ResolvedCompression("") != "none" {
		t.Fatalf("expected compression=none, got %q", cfg.OTel.ResolvedCompression(""))
	}
	if cfg.OTel.ResolvedLogsMinLevel() != "warn" || cfg.OTel.ResolvedLogsSampleRatio() != 0.25 {
		t.Fatalf("unexpected logs filter config: min_level=%q ratio=%v", cfg.OTel.ResolvedLogsMinLevel(), cfg.OTel.ResolvedLogsSampleRatio())
	}
}

func TestOTelEnvDisablersAndValidation(t *testing.T) {
	t.Run("OTEL_SDK_DISABLED=true forces otel disabled", func(t *testing.T) {
		setTestBootstrapKeyEnv(t)
		t.Setenv("GATEWAY_ENV", "development")
		t.Setenv("GATEWAY_OTEL_ENABLED", "true")
		t.Setenv("OTEL_SDK_DISABLED", "true")
		cfg, err := Load("")
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if cfg.OTel.Enabled || cfg.OTel.TracesEnabled() || cfg.OTel.MetricsEnabled() || cfg.OTel.LogsEnabled() {
			t.Fatalf("expected OTEL_SDK_DISABLED=true to disable all signals: %+v", cfg.OTel)
		}
	})

	t.Run("OTEL_LOGS_EXPORTER=none disables logs only", func(t *testing.T) {
		setTestBootstrapKeyEnv(t)
		t.Setenv("GATEWAY_ENV", "development")
		t.Setenv("GATEWAY_OTEL_ENABLED", "true")
		t.Setenv("OTEL_LOGS_EXPORTER", "none")
		cfg, err := Load("")
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if !cfg.OTel.TracesEnabled() || !cfg.OTel.MetricsEnabled() || cfg.OTel.LogsEnabled() {
			t.Fatalf("expected OTEL_LOGS_EXPORTER=none to disable logs only: %+v", cfg.OTel)
		}
	})

	t.Run("rejects grpc protocol, unsupported exporter, and invalid logs config", func(t *testing.T) {
		t.Setenv("GATEWAY_ENV", "development")
		t.Setenv("OTEL_EXPORTER_OTLP_PROTOCOL", "grpc")
		if _, err := Load(""); err == nil {
			t.Fatal("expected OTEL_EXPORTER_OTLP_PROTOCOL=grpc to fail validation")
		}
		t.Setenv("OTEL_EXPORTER_OTLP_PROTOCOL", "http/protobuf")
		t.Setenv("OTEL_TRACES_EXPORTER", "jaeger")
		if _, err := Load(""); err == nil {
			t.Fatal("expected OTEL_TRACES_EXPORTER=jaeger to fail validation")
		}
		t.Setenv("OTEL_TRACES_EXPORTER", "otlp")
		t.Setenv("GATEWAY_OTEL_LOGS_MIN_LEVEL", "verbose")
		if _, err := Load(""); err == nil {
			t.Fatal("expected invalid GATEWAY_OTEL_LOGS_MIN_LEVEL to fail validation")
		}
		t.Setenv("GATEWAY_OTEL_LOGS_MIN_LEVEL", "info")
		t.Setenv("GATEWAY_OTEL_LOGS_SAMPLE_RATIO", "1.5")
		if _, err := Load(""); err == nil {
			t.Fatal("expected out-of-range GATEWAY_OTEL_LOGS_SAMPLE_RATIO to fail validation")
		}
	})
}

func TestOTelEnvPrecedenceAndPerSignalHeaderFailureModes(t *testing.T) {
	t.Run("precedence YAML < OTEL_* < GATEWAY_OTEL_*", func(t *testing.T) {
		setTestBootstrapKeyEnv(t)
		dir := t.TempDir()
		cfgPath := filepath.Join(dir, "otel-precedence.yaml")
		if err := os.WriteFile(cfgPath, []byte(`
server:
  environment: "development"
otel:
  enabled: true
  service_name: "from-yaml"
  endpoint: "https://yaml.example.com:4318"
  timeout: 15s
`), 0o600); err != nil {
			t.Fatalf("write yaml: %v", err)
		}

		t.Setenv("OTEL_SERVICE_NAME", "from-otel-env")
		t.Setenv("OTEL_EXPORTER_OTLP_TIMEOUT", "4000")
		t.Setenv("GATEWAY_OTEL_SERVICE_NAME", "from-gateway-env")
		t.Setenv("GATEWAY_OTEL_TIMEOUT", "2s")

		cfg, err := Load(cfgPath)
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if cfg.OTel.ServiceName != "from-gateway-env" {
			t.Fatalf("expected GATEWAY_OTEL_SERVICE_NAME to win, got %q", cfg.OTel.ServiceName)
		}
		if cfg.OTel.Timeout != 2*time.Second {
			t.Fatalf("expected GATEWAY_OTEL_TIMEOUT (2s) to win over OTEL_EXPORTER_OTLP_TIMEOUT, got %v", cfg.OTel.Timeout)
		}
	})

	t.Run("rejects unresolved os.environ in per-signal headers and preserves unresolved in EffectiveOTelConfig", func(t *testing.T) {
		dir := t.TempDir()
		cfgPath := filepath.Join(dir, "bad-signal-hdr.yaml")
		if err := os.WriteFile(cfgPath, []byte(`
server:
  environment: "development"
otel:
  enabled: true
  endpoint: "https://otel.example.com:4318"
  traces:
    headers:
      Authorization: "os.environ/MISSING_TRACES_SECRET_FOR_TEST"
`), 0o600); err != nil {
			t.Fatalf("write yaml: %v", err)
		}
		if _, err := Load(cfgPath); err == nil {
			t.Fatal("expected unresolved os.environ/ in otel.traces.headers to fail closed")
		}

		rawCfg := Default()
		rawCfg.Tracing.Enabled = true
		rawCfg.Tracing.Headers = map[string]string{"Authorization": "os.environ/MISSING_LEGACY_SECRET"}
		eff := rawCfg.EffectiveOTelConfig()
		if eff.Headers["Authorization"] != "os.environ/MISSING_LEGACY_SECRET" {
			t.Fatalf("expected EffectiveOTelConfig to preserve unresolved ref (fail-closed), got %q", eff.Headers["Authorization"])
		}
	})

	t.Run("rejects signal-specific grpc protocol, invalid compression, and non-positive timeout", func(t *testing.T) {
		t.Setenv("GATEWAY_ENV", "development")
		t.Setenv("OTEL_EXPORTER_OTLP_TRACES_PROTOCOL", "grpc")
		if _, err := Load(""); err == nil {
			t.Fatal("expected OTEL_EXPORTER_OTLP_TRACES_PROTOCOL=grpc to fail")
		}
		t.Setenv("OTEL_EXPORTER_OTLP_TRACES_PROTOCOL", "http/protobuf")
		t.Setenv("OTEL_EXPORTER_OTLP_LOGS_COMPRESSION", "brotli")
		if _, err := Load(""); err == nil {
			t.Fatal("expected unsupported OTEL_EXPORTER_OTLP_LOGS_COMPRESSION=brotli to fail")
		}
		t.Setenv("OTEL_EXPORTER_OTLP_LOGS_COMPRESSION", "gzip")
		t.Setenv("OTEL_EXPORTER_OTLP_METRICS_TIMEOUT", "-100")
		if _, err := Load(""); err == nil {
			t.Fatal("expected negative OTEL_EXPORTER_OTLP_METRICS_TIMEOUT to fail")
		}
	})
}
