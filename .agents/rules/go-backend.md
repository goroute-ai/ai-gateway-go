---
trigger: glob
globs: "**/*.go, go.mod"
description: "Go backend architecture, public SDK isolation, router performance, and verification standards for GoRoute AI Gateway."
---

# Go Backend & SDK Rules

- **Dependency Direction**: Keep package dependencies pointed inward toward `internal/domain/` types and repository/adapter interfaces.
- **Public SDK Isolation (`pkg/gateway/`)**: Keep all exported types and options in `pkg/gateway/` self-contained (`WithEnvironment`, `WithMasterEncryptionKey`, `WithSessionSecret`, fail-closed `WithPostgres` production default, `WithLogger` `ContextHandler` wrapping, `WithRemote` global-logger isolation, `CustomAuthenticator`, `CustomAuthorizer`, `KeySecretSink`, `RoutingPlugin`, `PreRouter`, `RoutingHints`, `ConnectRealtime`, modality/spend/file helpers). Never expose `internal/*` types in `pkg/gateway` exported signatures (enforced by `TestPublicAPISurfaceHasNoInternalTypeLeaks`).
- **Router Hot-Path Performance (`internal/router/`)**:
  - Keep single-tier fast paths zero-alloc and Stage 1 + Stage 2 non-embedding routing overhead within `< 500 µs` P99 in memory (`< 2 ms` with Redis pipelining).
  - Preserve lone-deployment circuit-breaker cooldown protection (minimum request volume & safety-net logic), priority tier step-downs, specialized fallback chains (`context_window_fallbacks`, `content_policy_fallbacks`, `fallback_targets`), PTU capacity sharing, and `PriorityScheduler` bounds.
  - Graceful degradation is allowed **only** for adaptive routing signals and affinity caches (falling back to local state with `gateway.routing.signal_degraded`), never for auth, RBAC, or quota checks.
- **Tri-State Model Capabilities & Pricing**:
  - Preserve explicit tri-state capabilities (`supported`, `unsupported`, `unknown`); never downgrade `unknown` to `unsupported` without verification.
  - Keep model pricing history append-only.
- **OpenAPI-First Provider Architecture**: Every first-class provider adapter under `internal/adapter/<provider>/` is backed by a pinned OpenAPI spec (`docs/openapi/<provider>.openapi.yaml`, with `*.codegen.yaml` + `oapi-codegen` for `groq`, `openrouter`, `ollama`, `gemini`, and all newly added providers), generated DTOs in `internal/openapi/providers/` via `make specgen`, `internal/security/network` SSRF enforcement, W3C `traceparent` injection, and bounded body reads. Load the `goroute-add-provider` skill when integrating a new provider.
- **Canonical Redaction, OTLP Observability & Orchestrator Bounds**:
  - Route all secret/PII/URL/error scrubbing through the zero-cycle `internal/redaction` package; never leak raw backend errors in HTTP 500 responses or `/readyz`.
  - Keep `internal/observability/` pure OTLP/HTTP 3-signal export (`otel.go`, `resource.go`, `export_health.go`, `log_filter.go`, `instruments.go`, `genai_spans.go`) with default-on severity-filtered logs (`otel.logs.min_level: info`) and dot-separated metrics (`gateway.*`, `gen_ai.*`); do not reintroduce Prometheus `/metrics` scraping.
  - Preserve `orchestrator.max_spend_micros` micro-dollar spend cap enforcement in `internal/orchestrator/tool_loop.go`.
- **Code Quality & Documentation**:
  - Exported APIs (especially `pkg/gateway/`) require intent-focused godoc comments starting with the symbol name and ending with a period (`revive: exported`, `godot`).
  - Wrap errors with `%w`, inspect with `errors.Is`/`errors.As`, pass `context.Context` as the first argument, and close HTTP bodies and SQL rows (`errorlint`, `noctx`, `bodyclose`, `sqlclosecheck`, `rowserrcheck`).
  - Prefer Go 1.26 idioms (`modernize`, `intrange`, `slices`/`maps`, `t.Helper()`, `t.Context()`); every `//nolint` directive must specify the linter name and a rationale (`nolintlint`).
  - Load the `goroute-go-quality` and `goroute-go-docs` skills when conducting Go code reviews, refactoring, or authoring documentation.
- **Verification**: Before finishing Go edits, run read-only `gofmt -l .`, `go vet ./...`, and `go test -race -count=1` on modified packages (plus `./tests/guardrails/...` when touching inference, MCP, A2A, or guardrails).
