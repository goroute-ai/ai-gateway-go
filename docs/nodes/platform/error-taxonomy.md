---
id: platform-error-taxonomy
title: Unified Error Taxonomy & Wire Envelopes
kind: reference
hub: platform
summary: Canonical GatewayError structure, non-leaking internal UpstreamCode classification, clean upstream JSON unwrapping, and OpenAI/Anthropic HTTP error envelopes.
code_paths:
  - internal/domain/errors.go
  - internal/httpx/errors.go
  - internal/server/http_conflict.go
  - internal/server/security_headers.go
  - internal/adapter/stream_error.go
tests:
  - internal/domain/errors_test.go
  - internal/httpx/errors_test.go
  - internal/router/error_classification_test.go
depends_on:
  - platform-system-topology
related:
  - platform-request-lifecycle
  - routing-reliability-and-fallbacks
  - security-ssrf-and-redaction
  - protocols-http-api-overview
rules:
  - .agents/rules/10-go-architecture.md
skills:
  - goroute-go-review
  - goroute-openapi-contract
source_of_truth:
  - internal/domain/errors.go
  - internal/httpx/errors.go
---

# Unified Error Taxonomy & Wire Envelopes

All gateway layers return `*domain.GatewayError` so HTTP handlers, routers, and SDK callers share a single structured error model without leaking raw upstream JSON or database internals.

## Canonical `domain.GatewayError`

| Field | JSON Tag | Purpose |
| --- | --- | --- |
| `StatusCode` | `json:"-"` | HTTP status code (`400`, `401`, `403`, `404`, `409`, `429`, `500`, `502`, `503`, `504`, `529`) |
| `Type` | `json:"type"` | OpenAI-compatible `ErrorType` enum (see table below) |
| `Code` | `json:"code"` | Machine-readable gateway code (e.g., `model_group_not_found`, `deployment_restricted`) |
| `UpstreamCode` | `json:"-"` | Internal upstream provider error code preserved for specialized fallback classification without wire leakage |
| `Message` | `json:"message"` | Clean human-readable message (unwrapped from upstream JSON envelopes; appends `(upstream request_id=...)` when present) |
| `Param` / `Provider` | `omitempty` | Optional invalid request parameter or upstream `ProviderType` |
| `RetryAfterSec` / `RateLimitMeta` | `json:"-"` | Translated into `Retry-After` and `X-RateLimit-*` HTTP headers by `internal/httpx` |
| `Retryable` / `AuthFailure` / `DefinitelyNotAccepted` | `json:"-"` | Reliability manager routing signals (circuit breaking, safe retries, non-idempotent guard) |

### Standard `ErrorType` Values

`invalid_request_error` · `authentication_error` · `permission_error` · `not_found_error` · `rate_limit_error` · `budget_exceeded_error` · `upstream_provider_error` · `server_error`.

## Upstream Error Unwrapping (`internal/domain/errors.go`)

`extractUpstreamError` parses common upstream JSON error formats (OpenAI/Groq/OpenRouter `{"error":{...}}`, Anthropic nested envelopes, Gemini object or array `[{...}]`, and generic `message`/`detail` objects) into:
- Clean human-readable `Message` (plain text or unrecognized JSON falls back to the trimmed raw body).
- Internal `UpstreamCode` extracted from `error.code`, `error.status`, `error.type`, or top-level `code`.

Keeping `UpstreamCode` unexported from JSON (`json:"-"`) preserves reliable classification for `context_window_fallbacks` and `content_policy_fallbacks` in `internal/router` without exposing provider-specific wire codes on gateway responses.

## Wire Serialization (`internal/httpx/errors.go`)

- **OpenAI Envelope (`httpx.WriteHTTPError`):** Default for `/v1/*`, `/admin/v1/*`, `/auth/*`. Emits `{"error":{"type":...,"code":...,"message":...}}` plus `Retry-After` and `X-RateLimit-{Limit,Remaining,Reset}-{Requests,Tokens}`, `X-RateLimit-Scope`, `X-RateLimit-Type`, and `X-RateLimit-Reset-At` when populated.
- **Anthropic Envelope (`httpx.WriteAnthropicHTTPError`):** Used on `/v1/messages` and `/anthropic/v1/*`. Emits `{"type":"error","error":{"type":...,"message":...}}`, mapping `529` / `overloaded_error` → `"overloaded_error"`, `budget_exceeded_error` → `"rate_limit_error"`, and server/upstream faults → `"api_error"`.
- **Internal Error Scrubbing (`writeInternalServerError`):** Server `500` responses log a scrubbed error via `logger.SanitizeError` and return a generic public message so DB/filesystem paths never reach callers.
- **Conflict Mapping (`internal/server/http_conflict.go`):** Maps PostgreSQL unique-violation (`23505`) and sentinel storage conflicts cleanly to `HTTP 409 Conflict`.

## Neighbors

- **Depends on:** [System Topology](./system-topology.md)
- **Related:** [Request Lifecycle](./request-lifecycle.md), [Reliability & Fallbacks](../routing/reliability-and-fallbacks.md), [SSRF & Redaction](../security/ssrf-and-redaction.md), [HTTP API Overview](../protocols/http-api-overview.md)
