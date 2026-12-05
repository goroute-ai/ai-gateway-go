package config

import (
	"fmt"
	"log/slog"
	"maps"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	defaultOTLPTimeout     = 10 * time.Second
	defaultOTLPLogsLevel   = "info"
	defaultOTelServiceName = "ai-gateway-go"
	otelLogLevelWarn       = "warn"
	otlpProtocolHTTPProto  = "http/protobuf"
)

// ResolvedLogsMinLevel returns the normalized minimum slog level for OTLP log export (default "info").
func (c OTelConfig) ResolvedLogsMinLevel() string {
	lvl := strings.ToLower(strings.TrimSpace(c.Logs.MinLevel))
	if lvl == "" {
		return defaultOTLPLogsLevel
	}
	if lvl == "warning" {
		return otelLogLevelWarn
	}
	return lvl
}

// ResolvedLogsSampleRatio returns the effective OTLP sub-WARN log sample ratio in [0.0, 1.0] (default 1.0).
func (c OTelConfig) ResolvedLogsSampleRatio() float64 {
	if c.Logs.SampleRatio == nil {
		return 1.0
	}
	return *c.Logs.SampleRatio
}

// ResolvedTimeout returns the effective OTLP/HTTP export timeout for a signal (default 10s).
func (c OTelConfig) ResolvedTimeout(signalOverride time.Duration) time.Duration {
	if signalOverride > 0 {
		return signalOverride
	}
	if c.Timeout > 0 {
		return c.Timeout
	}
	return defaultOTLPTimeout
}

// ResolvedCompression returns the configured OTLP/HTTP payload compression ("gzip", "none", or "" for exporter default).
func (c OTelConfig) ResolvedCompression(signalOverride string) string {
	if comp := strings.ToLower(strings.TrimSpace(signalOverride)); comp != "" {
		return comp
	}
	return strings.ToLower(strings.TrimSpace(c.Compression))
}

// ResolvedHeaders merges base otel.headers with optional per-signal header overrides.
func (c OTelConfig) ResolvedHeaders(signalHeaders map[string]string) map[string]string {
	if len(c.Headers) == 0 && len(signalHeaders) == 0 {
		return nil
	}
	out := make(map[string]string, len(c.Headers)+len(signalHeaders))
	maps.Copy(out, c.Headers)
	maps.Copy(out, signalHeaders)
	return out
}

// EffectiveOTelConfig returns a normalized OTelConfig with legacy tracing: fallbacks
// applied safely (preserving unresolved os.environ/ references so validation fails closed).
func (c *Config) EffectiveOTelConfig() OTelConfig {
	if c == nil {
		return OTelConfig{ServiceName: defaultOTelServiceName}
	}
	cp := *c
	cp.OTel.Headers = maps.Clone(c.OTel.Headers)
	cp.OTel.Traces.Headers = maps.Clone(c.OTel.Traces.Headers)
	cp.OTel.Metrics.Headers = maps.Clone(c.OTel.Metrics.Headers)
	cp.OTel.Logs.Headers = maps.Clone(c.OTel.Logs.Headers)
	cp.mergeLegacyTracingConfig(false)
	if strings.TrimSpace(cp.OTel.ServiceName) == "" {
		cp.OTel.ServiceName = defaultOTelServiceName
	}
	if strings.TrimSpace(cp.OTel.DeploymentEnvironment) == "" {
		cp.OTel.DeploymentEnvironment = strings.TrimSpace(cp.Server.Environment)
	}
	return cp.OTel
}

func parseOTLPHeadersEnv(raw string) map[string]string {
	out := make(map[string]string)
	for pair := range strings.SplitSeq(raw, ",") {
		pair = strings.TrimSpace(pair)
		if pair == "" {
			continue
		}
		k, v, ok := strings.Cut(pair, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if unescaped, err := url.PathUnescape(v); err == nil {
			v = unescaped
		}
		if k != "" {
			out[k] = v
		}
	}
	return out
}

func mergeOTLPHeadersEnv(envKey string, dst *map[string]string) {
	rawHeaders := strings.TrimSpace(os.Getenv(envKey))
	if rawHeaders == "" {
		return
	}
	if *dst == nil {
		*dst = make(map[string]string)
	}
	maps.Copy(*dst, parseOTLPHeadersEnv(rawHeaders))
}

func (c *Config) recordEnvErr(err error) {
	if c.envErr == nil {
		c.envErr = err
	}
}

func (c *Config) envOTelTimeoutMs(envKey string, dst *time.Duration) {
	raw := strings.TrimSpace(os.Getenv(envKey))
	if raw == "" {
		return
	}
	if ms, err := strconv.Atoi(raw); err == nil {
		if ms <= 0 {
			c.recordEnvErr(fmt.Errorf("invalid %s=%q: must be positive milliseconds", envKey, raw))
			return
		}
		*dst = time.Duration(ms) * time.Millisecond
		return
	}
	if d, err := time.ParseDuration(raw); err == nil && d > 0 {
		*dst = d
		return
	}
	c.recordEnvErr(fmt.Errorf("invalid %s=%q: expected positive milliseconds or duration", envKey, raw))
}

func (c *Config) envFloatPtr(envKey string, dst **float64) {
	raw := strings.TrimSpace(os.Getenv(envKey))
	if raw == "" {
		return
	}
	val, err := strconv.ParseFloat(raw, 64)
	if err != nil {
		c.recordEnvErr(fmt.Errorf("invalid %s=%q: %w", envKey, raw, err))
		return
	}
	*dst = &val
}

func (c *Config) applyOTelExporterEnv(envKey string, enabledPtr **bool) {
	raw := strings.ToLower(strings.TrimSpace(os.Getenv(envKey)))
	if raw == "" {
		return
	}
	switch raw {
	case "none":
		disabled := false
		*enabledPtr = &disabled
	case "otlp":
		// Keep default/configured enabled state; OTLP is GoRoute's only exporter.
	default:
		c.recordEnvErr(fmt.Errorf("unsupported %s=%q: GoRoute supports only \"otlp\" or \"none\"", envKey, raw))
	}
}

func (c *Config) applyOTelEnvOverrides() {
	// Standard OpenTelemetry environment variables (lowest precedence among env vars).
	envTrimStr("OTEL_SERVICE_NAME", &c.OTel.ServiceName)
	envTrimStr("OTEL_SERVICE_VERSION", &c.OTel.ServiceVersion)
	envTrimStr("OTEL_EXPORTER_OTLP_PROTOCOL", &c.OTel.Protocol)
	for _, sigProtoEnv := range []string{
		"OTEL_EXPORTER_OTLP_TRACES_PROTOCOL",
		"OTEL_EXPORTER_OTLP_METRICS_PROTOCOL",
		"OTEL_EXPORTER_OTLP_LOGS_PROTOCOL",
	} {
		if raw := strings.ToLower(strings.TrimSpace(os.Getenv(sigProtoEnv))); raw != "" && raw != otlpProtocolHTTPProto {
			c.recordEnvErr(fmt.Errorf("unsupported %s=%q: GoRoute supports %q only", sigProtoEnv, raw, otlpProtocolHTTPProto))
		}
	}
	envTrimStr("OTEL_EXPORTER_OTLP_ENDPOINT", &c.OTel.Endpoint)
	envTrimStr("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", &c.OTel.Traces.Endpoint)
	envTrimStr("OTEL_EXPORTER_OTLP_METRICS_ENDPOINT", &c.OTel.Metrics.Endpoint)
	envTrimStr("OTEL_EXPORTER_OTLP_LOGS_ENDPOINT", &c.OTel.Logs.Endpoint)
	mergeOTLPHeadersEnv("OTEL_EXPORTER_OTLP_HEADERS", &c.OTel.Headers)
	mergeOTLPHeadersEnv("OTEL_EXPORTER_OTLP_TRACES_HEADERS", &c.OTel.Traces.Headers)
	mergeOTLPHeadersEnv("OTEL_EXPORTER_OTLP_METRICS_HEADERS", &c.OTel.Metrics.Headers)
	mergeOTLPHeadersEnv("OTEL_EXPORTER_OTLP_LOGS_HEADERS", &c.OTel.Logs.Headers)
	c.envOTelTimeoutMs("OTEL_EXPORTER_OTLP_TIMEOUT", &c.OTel.Timeout)
	c.envOTelTimeoutMs("OTEL_EXPORTER_OTLP_TRACES_TIMEOUT", &c.OTel.Traces.Timeout)
	c.envOTelTimeoutMs("OTEL_EXPORTER_OTLP_METRICS_TIMEOUT", &c.OTel.Metrics.Timeout)
	c.envOTelTimeoutMs("OTEL_EXPORTER_OTLP_LOGS_TIMEOUT", &c.OTel.Logs.Timeout)
	envTrimStr("OTEL_EXPORTER_OTLP_COMPRESSION", &c.OTel.Compression)
	envTrimStr("OTEL_EXPORTER_OTLP_TRACES_COMPRESSION", &c.OTel.Traces.Compression)
	envTrimStr("OTEL_EXPORTER_OTLP_METRICS_COMPRESSION", &c.OTel.Metrics.Compression)
	envTrimStr("OTEL_EXPORTER_OTLP_LOGS_COMPRESSION", &c.OTel.Logs.Compression)
	c.applyOTelExporterEnv("OTEL_TRACES_EXPORTER", &c.OTel.Traces.Enabled)
	c.applyOTelExporterEnv("OTEL_METRICS_EXPORTER", &c.OTel.Metrics.Enabled)
	c.applyOTelExporterEnv("OTEL_LOGS_EXPORTER", &c.OTel.Logs.Enabled)
	envTrimStr("OTEL_TRACES_SAMPLER", &c.OTel.Traces.Sampler)
	c.envFloat("OTEL_TRACES_SAMPLER_ARG", &c.OTel.Traces.SamplerArg)
	if rawMs := strings.TrimSpace(os.Getenv("OTEL_METRIC_EXPORT_INTERVAL")); rawMs != "" {
		if ms, err := strconv.Atoi(rawMs); err == nil && ms > 0 {
			c.OTel.Metrics.ExportInterval = time.Duration(ms) * time.Millisecond
		}
	}

	// GoRoute-specific OTel env overrides (higher precedence than generic OTEL_*).
	c.envBool("GATEWAY_OTEL_ENABLED", &c.OTel.Enabled)
	envTrimStr("GATEWAY_OTEL_ENDPOINT", &c.OTel.Endpoint)
	envTrimStr("GATEWAY_OTEL_PROTOCOL", &c.OTel.Protocol)
	c.envDuration("GATEWAY_OTEL_TIMEOUT", &c.OTel.Timeout)
	envTrimStr("GATEWAY_OTEL_COMPRESSION", &c.OTel.Compression)
	envTrimStr("GATEWAY_OTEL_SERVICE_NAME", &c.OTel.ServiceName)
	envTrimStr("GATEWAY_OTEL_SERVICE_VERSION", &c.OTel.ServiceVersion)
	envTrimStr("GATEWAY_OTEL_DEPLOYMENT_ENVIRONMENT", &c.OTel.DeploymentEnvironment)
	mergeOTLPHeadersEnv("GATEWAY_OTEL_HEADERS", &c.OTel.Headers)
	c.envBoolPtr("GATEWAY_OTEL_TRACES_ENABLED", &c.OTel.Traces.Enabled)
	envTrimStr("GATEWAY_OTEL_TRACES_ENDPOINT", &c.OTel.Traces.Endpoint)
	envTrimStr("GATEWAY_OTEL_TRACES_SAMPLER", &c.OTel.Traces.Sampler)
	c.envFloat("GATEWAY_OTEL_TRACES_SAMPLER_ARG", &c.OTel.Traces.SamplerArg)
	c.envBool("GATEWAY_OTEL_TRACES_CAPTURE_CONTENT", &c.OTel.Traces.CaptureContent)
	c.envBoolPtr("GATEWAY_OTEL_METRICS_ENABLED", &c.OTel.Metrics.Enabled)
	envTrimStr("GATEWAY_OTEL_METRICS_ENDPOINT", &c.OTel.Metrics.Endpoint)
	c.envDuration("GATEWAY_OTEL_METRICS_EXPORT_INTERVAL", &c.OTel.Metrics.ExportInterval)
	c.envBoolPtr("GATEWAY_OTEL_LOGS_ENABLED", &c.OTel.Logs.Enabled)
	envTrimStr("GATEWAY_OTEL_LOGS_ENDPOINT", &c.OTel.Logs.Endpoint)
	envTrimStr("GATEWAY_OTEL_LOGS_MIN_LEVEL", &c.OTel.Logs.MinLevel)
	c.envFloatPtr("GATEWAY_OTEL_LOGS_SAMPLE_RATIO", &c.OTel.Logs.SampleRatio)

	// Per the OpenTelemetry SDK specification, OTEL_SDK_DISABLED=true is a master kill switch.
	if rawDisabled := strings.TrimSpace(os.Getenv("OTEL_SDK_DISABLED")); rawDisabled != "" {
		disabled, err := strconv.ParseBool(rawDisabled)
		if err != nil {
			c.recordEnvErr(fmt.Errorf("invalid OTEL_SDK_DISABLED=%q: %w", rawDisabled, err))
		} else if disabled {
			c.OTel.Enabled = false
		}
	}
}

func (c *Config) mergeLegacyTracingConfig(warn bool) {
	hasLegacy := c.Tracing.Enabled ||
		strings.TrimSpace(c.Tracing.OTLPEndpoint) != "" ||
		strings.TrimSpace(c.Tracing.ServiceName) != "" ||
		len(c.Tracing.Headers) > 0
	if !hasLegacy {
		return
	}
	if warn {
		slog.Warn("Deprecated top-level tracing config block detected; migrate to otel.*",
			slog.String("component", "config"),
			slog.String("deprecated_key", "tracing"),
		)
	}
	if c.Tracing.Enabled && !c.OTel.Enabled {
		c.OTel.Enabled = true
		// Preserve historical behavior for legacy trace-only configs: do not auto-enable
		// OTLP log export unless the operator explicitly opted into otel.logs.enabled.
		if c.OTel.Logs.Enabled == nil {
			disabled := false
			c.OTel.Logs.Enabled = &disabled
		}
	}
	if strings.TrimSpace(c.OTel.Endpoint) == "" && strings.TrimSpace(c.Tracing.OTLPEndpoint) != "" {
		c.OTel.Endpoint = strings.TrimSpace(c.Tracing.OTLPEndpoint)
	}
	if svc := strings.TrimSpace(c.Tracing.ServiceName); svc != "" && (strings.TrimSpace(c.OTel.ServiceName) == "" || c.OTel.ServiceName == defaultOTelServiceName) {
		c.OTel.ServiceName = svc
	}
	if len(c.Tracing.Headers) > 0 {
		if c.OTel.Headers == nil {
			c.OTel.Headers = make(map[string]string, len(c.Tracing.Headers))
		}
		for k, v := range c.Tracing.Headers {
			if _, exists := c.OTel.Headers[k]; !exists {
				c.OTel.Headers[k] = resolveEnvValuePreserveMissing(v)
			}
		}
	}
}

func (c *Config) resolveOTelHeaderSecrets() {
	for _, hdrs := range []map[string]string{
		c.OTel.Headers,
		c.OTel.Traces.Headers,
		c.OTel.Metrics.Headers,
		c.OTel.Logs.Headers,
		c.Tracing.Headers,
	} {
		for k, v := range hdrs {
			hdrs[k] = resolveEnvValuePreserveMissing(v)
		}
	}
}

func (c *Config) validateOTelConfig() error {
	c.mergeLegacyTracingConfig(true)

	if strings.TrimSpace(c.OTel.ServiceName) == "" {
		c.OTel.ServiceName = defaultOTelServiceName
	}
	if strings.TrimSpace(c.OTel.DeploymentEnvironment) == "" {
		c.OTel.DeploymentEnvironment = strings.TrimSpace(c.Server.Environment)
	}
	if proto := strings.ToLower(strings.TrimSpace(c.OTel.Protocol)); proto != "" && proto != otlpProtocolHTTPProto {
		return fmt.Errorf("unsupported otel.protocol %q: GoRoute supports %q only", c.OTel.Protocol, otlpProtocolHTTPProto)
	}
	if err := validateOTelTimeouts(c.OTel); err != nil {
		return err
	}
	if err := validateOTelCompression(c.OTel); err != nil {
		return err
	}
	if c.OTel.Metrics.ExportInterval < 0 {
		return fmt.Errorf("invalid otel.metrics.export_interval: %v", c.OTel.Metrics.ExportInterval)
	}
	if c.OTel.Metrics.ExportInterval == 0 {
		c.OTel.Metrics.ExportInterval = 60 * time.Second
	}
	if err := validateOTelTracesAndLogs(&c.OTel); err != nil {
		return err
	}
	return validateOTelHeaders(c.OTel)
}

func validateOTelTimeouts(otelCfg OTelConfig) error {
	for _, item := range []struct {
		name string
		val  time.Duration
	}{
		{"otel.timeout", otelCfg.Timeout},
		{"otel.traces.timeout", otelCfg.Traces.Timeout},
		{"otel.metrics.timeout", otelCfg.Metrics.Timeout},
		{"otel.logs.timeout", otelCfg.Logs.Timeout},
	} {
		if item.val < 0 {
			return fmt.Errorf("invalid %s: %v (must be >= 0)", item.name, item.val)
		}
	}
	return nil
}

func validateOTelCompression(otelCfg OTelConfig) error {
	for _, item := range []struct {
		name string
		val  string
	}{
		{"otel.compression", otelCfg.Compression},
		{"otel.traces.compression", otelCfg.Traces.Compression},
		{"otel.metrics.compression", otelCfg.Metrics.Compression},
		{"otel.logs.compression", otelCfg.Logs.Compression},
	} {
		switch strings.ToLower(strings.TrimSpace(item.val)) {
		case "", "gzip", "none":
		default:
			return fmt.Errorf("invalid %s %q: expected gzip or none", item.name, item.val)
		}
	}
	return nil
}

func validateOTelTracesAndLogs(otelCfg *OTelConfig) error {
	if sampler := strings.ToLower(strings.TrimSpace(otelCfg.Traces.Sampler)); sampler != "" {
		switch sampler {
		case "always_on", "always_off", "traceidratio", "parentbased_always_on", "parentbased_always_off", "parentbased_traceidratio":
			otelCfg.Traces.Sampler = sampler
		default:
			return fmt.Errorf("invalid otel.traces.sampler %q", otelCfg.Traces.Sampler)
		}
	}
	if otelCfg.Traces.SamplerArg < 0 || otelCfg.Traces.SamplerArg > 1 {
		return fmt.Errorf("invalid otel.traces.sampler_arg: %v (must be in [0, 1])", otelCfg.Traces.SamplerArg)
	}
	if minLvl := strings.ToLower(strings.TrimSpace(otelCfg.Logs.MinLevel)); minLvl != "" {
		switch minLvl {
		case "debug", "info", otelLogLevelWarn, "warning", "error":
			if minLvl == "warning" {
				minLvl = otelLogLevelWarn
			}
			otelCfg.Logs.MinLevel = minLvl
		default:
			return fmt.Errorf("invalid otel.logs.min_level %q: expected debug, info, warn, or error", otelCfg.Logs.MinLevel)
		}
	}
	if otelCfg.Logs.SampleRatio != nil && (*otelCfg.Logs.SampleRatio < 0 || *otelCfg.Logs.SampleRatio > 1) {
		return fmt.Errorf("invalid otel.logs.sample_ratio: %v (must be in [0, 1])", *otelCfg.Logs.SampleRatio)
	}
	return nil
}

func validateOTelHeaders(otelCfg OTelConfig) error {
	for _, group := range []struct {
		name string
		hdrs map[string]string
	}{
		{"otel.headers", otelCfg.Headers},
		{"otel.traces.headers", otelCfg.Traces.Headers},
		{"otel.metrics.headers", otelCfg.Metrics.Headers},
		{"otel.logs.headers", otelCfg.Logs.Headers},
	} {
		for k, v := range group.hdrs {
			if isUnresolvedEnvReference(v) {
				return fmt.Errorf("%s[%q] contains an unresolved environment variable reference", group.name, k)
			}
		}
	}
	return nil
}
