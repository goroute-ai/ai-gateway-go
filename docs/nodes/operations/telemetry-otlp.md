---
id: operations-telemetry-otlp
title: Pure OTLP/HTTP Observability (Traces, Metrics & Logs)
kind: architecture
hub: operations
summary: Pure OTLP/HTTP (http/protobuf) 3-signal export over SSRF-governed transport, GenAI semantic conventions, dot-separated gateway.* metrics, post-scrub logs, export health, and alerts.
code_paths:
  - internal/observability/otel.go
  - internal/observability/resource.go
  - internal/observability/instruments.go
  - internal/observability/genai_spans.go
  - internal/observability/export_health.go
  - internal/observability/log_filter.go
  - internal/observability/collector.go
  - internal/observability/tracing_otlp.go
  - internal/observability/guardrails.go
  - deployments/monitoring/prometheus-alerts.yaml
tests:
  - internal/observability/observability_test.go
  - internal/observability/cardinality_and_trace_header_test.go
  - internal/observability/resource_and_export_health_test.go
  - internal/observability/span_redaction_test.go
  - internal/observability/tracing_otlp_test.go
depends_on:
  - platform-request-lifecycle
  - security-ssrf-and-redaction
related:
  - operations-config-core-reference
  - operations-verification-chaos-dr
  - protocols-operator-web-ui
  - security-guardrails
rules:
  - .agents/rules/00-core-invariants.md
  - .agents/rules/20-security-and-auth.md
skills:
  - goroute-navigate
  - goroute-go-review
source_of_truth:
  - internal/observability/otel.go
  - internal/observability/instruments.go
  - deployments/monitoring/prometheus-alerts.yaml
---

# Pure OTLP/HTTP Observability (Traces, Metrics & Logs)

GoRoute exports all three OpenTelemetry signals (**Traces**, **Metrics**, and **Logs**) exclusively over **OTLP/HTTP (`http/protobuf`)** routed through GoRoute's SSRF-governed transport (`internal/security/network`) with direct export timeout enforcement (`default 10s`). Legacy Prometheus `/metrics` scrape endpoints and vendor-specific exporters are intentionally excluded; connect external observability backends directly or through an OpenTelemetry Collector.

## 3-Signal OTLP/HTTP Runtime (`internal/observability/`)

- **Traces (`otlptracehttp`, `genai_spans.go`, `tracing_otlp.go`):** Propagates W3C `traceparent` / `tracestate` across all 6 upstream provider adapters (`openai`, `anthropic`, `groq`, `openrouter`, `ollama`, `gemini`). Emits low-cardinality route spans plus GenAI (`chat`, `embeddings`, `execute_tool`, `invoke_agent`, `gen_ai.first_token`), `cache.lookup`, and canonically redacted `guardrail.evaluate` child spans (`capture_content: false` default).
- **Metrics (`otlpmetrichttp`, `instruments.go`):** Emits OpenTelemetry GenAI semantic conventions (`gen_ai.client.operation.duration`, `gen_ai.client.token.usage`, `gen_ai.server.time_to_first_token`) and pure dot-separated `gateway.*` counters/histograms/gauges (`gateway.requests`, `gateway.cache.*`, `gateway.guardrail.*`, `gateway.mcp.requests`, `gateway.a2a.requests`, `gateway.vault.decrypt_failures`, `gateway.vault.legacy_aad_fallback`, `gateway.finops.outbox.*`, `gateway.audit.siem.*`, `gateway.redis.circuit_breaker.state`, `gateway.deployment.healthy`, `gateway.routing.signal_degraded`, upstream HTTP connection-pool gauges, and non-STW `runtime/metrics` Go GC/memory gauges).
- **Post-Scrub Logs (`otelslog` + `otlploghttp`, `log_filter.go`):** Enabled by default when `otel.enabled: true` (`min_level: info`, suppressing `DEBUG` health probes). Enriches records with `trace_id`, `span_id`, `org_id`, `team_id`, `virtual_key_id`, and `user_id` after `internal/redaction` scrubbing.
- **Resource Detection (`resource.go`):** Attaches `telemetry.sdk.*`, `OTEL_RESOURCE_ATTRIBUTES`, `host.name`, container/OS metadata, `service.instance.id`, `service.name`, `service.version`, and `deployment.environment.name` safely in distroless containers.

## Standard `OTEL_*` Env Vars, Export Health & Alerts

- **Standard Env Precedence:** Honors `OTEL_SDK_DISABLED=true`, `OTEL_EXPORTER_OTLP_{ENDPOINT,PROTOCOL,TIMEOUT,COMPRESSION,HEADERS}` (RFC 3986 percent-encoded), per-signal `OTEL_{TRACES,METRICS,LOGS}_EXPORTER=none`, `OTEL_TRACES_SAMPLER{,_ARG}`, `OTEL_METRIC_EXPORT_INTERVAL`, `OTEL_SERVICE_NAME`, and `OTEL_RESOURCE_ATTRIBUTES`. Unsupported protocols (such as `grpc`) or exporters fail startup closed.
- **Fail-Open Export Health (`export_health.go`, `collector.go`):** Collector outages never fail inference. Per-signal wrappers and a recursion-safe stdout-only `otel.ErrorHandler` (using `WithSkipOTLPLog` to avoid log loops) expose sanitized `otel_export_errors`, `otel_export_last_error`, `otel_export_last_success_at`, and `otel_export_by_signal` on `GET /admin/v1/observability/metrics` (alongside a bounded `1,024`-sample sliding latency window for the Operator UI).
- **SLO & Health Alerts (`deployments/monitoring/prometheus-alerts.yaml`):** Provides multi-window 99.9% SLO burn-rate rules (`14.4x` critical, `6x` warning) plus alerts for FinOps/SIEM outbox dead letters, quota recovery failures, Redis routing degradation, and Vault decrypt errors (validated via `make test-verify-slo`).

## Neighbors

- **Depends on:** [Request Lifecycle](../platform/request-lifecycle.md), [SSRF & Redaction](../security/ssrf-and-redaction.md)
- **Related:** [Core Config Reference](./config-core-reference.md), [Verification, Chaos & DR](./verification-chaos-dr.md), [Operator Web UI](../protocols/operator-web-ui.md), [Guardrails](../security/guardrails.md)
