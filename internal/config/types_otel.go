package config

import (
	"net/url"
	"strings"
	"time"
)

// TracingConfig is a deprecated YAML alias for OTelConfig kept for backward compatibility.
type TracingConfig struct {
	Enabled      bool              `yaml:"enabled" json:"enabled"`
	OTLPEndpoint string            `yaml:"otlp_endpoint" json:"otlp_endpoint" redact:"url"`
	ServiceName  string            `yaml:"service_name" json:"service_name"`
	Headers      map[string]string `yaml:"headers,omitempty" json:"headers,omitempty" redact:"secret"`
}

// OTelTracesConfig configures OpenTelemetry OTLP/HTTP trace export.
type OTelTracesConfig struct {
	Enabled        *bool             `yaml:"enabled,omitempty" json:"enabled"`
	Endpoint       string            `yaml:"endpoint,omitempty" json:"endpoint,omitempty" redact:"url"`
	Headers        map[string]string `yaml:"headers,omitempty" json:"headers,omitempty" redact:"secret"`
	Timeout        time.Duration     `yaml:"timeout,omitempty" json:"timeout,omitempty"`
	Compression    string            `yaml:"compression,omitempty" json:"compression,omitempty"`
	Sampler        string            `yaml:"sampler,omitempty" json:"sampler,omitempty"`
	SamplerArg     float64           `yaml:"sampler_arg,omitempty" json:"sampler_arg,omitempty"`
	CaptureContent bool              `yaml:"capture_content,omitempty" json:"capture_content"`
}

// OTelMetricsConfig configures OpenTelemetry OTLP/HTTP periodic metric export.
type OTelMetricsConfig struct {
	Enabled        *bool             `yaml:"enabled,omitempty" json:"enabled"`
	Endpoint       string            `yaml:"endpoint,omitempty" json:"endpoint,omitempty" redact:"url"`
	Headers        map[string]string `yaml:"headers,omitempty" json:"headers,omitempty" redact:"secret"`
	Timeout        time.Duration     `yaml:"timeout,omitempty" json:"timeout,omitempty"`
	Compression    string            `yaml:"compression,omitempty" json:"compression,omitempty"`
	ExportInterval time.Duration     `yaml:"export_interval,omitempty" json:"export_interval"`
}

// OTelLogsConfig configures OpenTelemetry OTLP/HTTP structured log export.
// Enabled defaults to true when otel.enabled is true (except via the legacy tracing: alias).
type OTelLogsConfig struct {
	Enabled     *bool             `yaml:"enabled,omitempty" json:"enabled"`
	Endpoint    string            `yaml:"endpoint,omitempty" json:"endpoint,omitempty" redact:"url"`
	Headers     map[string]string `yaml:"headers,omitempty" json:"headers,omitempty" redact:"secret"`
	Timeout     time.Duration     `yaml:"timeout,omitempty" json:"timeout,omitempty"`
	Compression string            `yaml:"compression,omitempty" json:"compression,omitempty"`
	MinLevel    string            `yaml:"min_level,omitempty" json:"min_level,omitempty"`
	SampleRatio *float64          `yaml:"sample_ratio,omitempty" json:"sample_ratio,omitempty"`
}

// OTelConfig configures unified 3-signal OpenTelemetry (OTLP/HTTP) telemetry export
// for traces, metrics, and logs using OpenTelemetry GenAI semantic conventions.
type OTelConfig struct {
	Enabled               bool              `yaml:"enabled" json:"enabled"`
	Endpoint              string            `yaml:"endpoint,omitempty" json:"endpoint,omitempty" redact:"url"`
	Protocol              string            `yaml:"protocol,omitempty" json:"protocol,omitempty"`
	Timeout               time.Duration     `yaml:"timeout,omitempty" json:"timeout,omitempty"`
	Compression           string            `yaml:"compression,omitempty" json:"compression,omitempty"`
	ServiceName           string            `yaml:"service_name,omitempty" json:"service_name"`
	ServiceVersion        string            `yaml:"service_version,omitempty" json:"service_version,omitempty"`
	DeploymentEnvironment string            `yaml:"deployment_environment,omitempty" json:"deployment_environment,omitempty"`
	Headers               map[string]string `yaml:"headers,omitempty" json:"headers,omitempty" redact:"secret"`
	Traces                OTelTracesConfig  `yaml:"traces,omitempty" json:"traces"`
	Metrics               OTelMetricsConfig `yaml:"metrics,omitempty" json:"metrics"`
	Logs                  OTelLogsConfig    `yaml:"logs,omitempty" json:"logs"`
}

// TracesEnabled reports whether OTLP trace export is enabled when OTel is enabled.
func (c OTelConfig) TracesEnabled() bool {
	if !c.Enabled {
		return false
	}
	if c.Traces.Enabled != nil {
		return *c.Traces.Enabled
	}
	return true
}

// MetricsEnabled reports whether OTLP metric export is enabled when OTel is enabled.
func (c OTelConfig) MetricsEnabled() bool {
	if !c.Enabled {
		return false
	}
	if c.Metrics.Enabled != nil {
		return *c.Metrics.Enabled
	}
	return true
}

// LogsEnabled reports whether OTLP log export is enabled when OTel is enabled.
// Defaults to true when otel.enabled is true unless explicitly disabled.
func (c OTelConfig) LogsEnabled() bool {
	if !c.Enabled {
		return false
	}
	if c.Logs.Enabled != nil {
		return *c.Logs.Enabled
	}
	return true
}

// ResolvedTracesEndpoint returns the effective OTLP/HTTP traces URL, or "" if none is configured.
func (c OTelConfig) ResolvedTracesEndpoint() string {
	return resolveOTLPSignalURL(c.Traces.Endpoint, c.Endpoint, "/v1/traces")
}

// ResolvedMetricsEndpoint returns the effective OTLP/HTTP metrics URL, or "" if none is configured.
func (c OTelConfig) ResolvedMetricsEndpoint() string {
	return resolveOTLPSignalURL(c.Metrics.Endpoint, c.Endpoint, "/v1/metrics")
}

// ResolvedLogsEndpoint returns the effective OTLP/HTTP logs URL, or "" if none is configured.
func (c OTelConfig) ResolvedLogsEndpoint() string {
	return resolveOTLPSignalURL(c.Logs.Endpoint, c.Endpoint, "/v1/logs")
}

func resolveOTLPSignalURL(signalOverride, baseEndpoint, defaultPath string) string {
	raw := strings.TrimSpace(signalOverride)
	fromBase := false
	if raw == "" {
		raw = strings.TrimSpace(baseEndpoint)
		fromBase = true
	}
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return raw
	}
	if fromBase {
		switch strings.TrimRight(u.Path, "/") {
		case "", "/v1/traces", "/v1/metrics", "/v1/logs":
			u.Path = defaultPath
		default:
			if !strings.HasSuffix(u.Path, defaultPath) {
				u.Path = strings.TrimRight(u.Path, "/") + defaultPath
			}
		}
	} else if u.Path == "" || u.Path == "/" {
		u.Path = defaultPath
	}
	return u.String()
}
