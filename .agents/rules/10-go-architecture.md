---
trigger: glob
globs: "**/*.go, go.mod"
description: "Go 1.26 architecture, inward layer boundaries, SDK isolation, router hot-path limits, and code quality standards."
---

# Go Architecture & Code Quality

- **Inward Layer Dependencies (`depguard`)**: Dependencies point inward toward `internal/domain/` (pure types, errors, interfaces) and repository/adapter contracts. Keep `internal/domain/` free of transport, storage, or provider imports.
- **Public SDK Isolation (`pkg/gateway/`)**:
  - Never expose `internal/*` types in `pkg/gateway/` exported signatures (`TestPublicAPISurfaceHasNoInternalTypeLeaks`).
  - Keep `pkg/gateway/client/` a thin remote client with zero `internal/` imports.
  - Preserve fail-closed `WithPostgres` production defaults, `WithLogger` `ContextHandler` wrapping, and `WithRemote` global-logger isolation.
- **Router Hot Path (`internal/router/`)**:
  - Keep single-tier fast paths zero-alloc and Stage 1 + Stage 2 non-embedding routing `< 500 µs` P99 in memory (`< 2 ms` with Redis pipelining).
  - Preserve lone-deployment circuit-breaker cooldown protection, priority tier step-downs, specialized fallback chains (`context_window_fallbacks`, `content_policy_fallbacks`, `fallback_targets`), PTU sharing, and `PriorityScheduler` bounds.
  - Graceful degradation (`gateway.routing.signal_degraded`) applies **only** to adaptive signals and affinity caches—never auth, RBAC, or quotas.
- **Capabilities, Adapters & Observability**:
  - Preserve tri-state capabilities (`supported`, `unsupported`, `unknown`); never downgrade `unknown` unverified. Keep pricing history append-only.
  - Back every provider adapter (`internal/adapter/<provider>/`) with generated OpenAPI DTOs, W3C `traceparent` injection, and bounded reads.
  - Keep `internal/observability/` pure OTLP/HTTP 3-signal export (`gateway.*`, `gen_ai.*`, `otel.logs.min_level: info`); no Prometheus `/metrics`.
  - Preserve `orchestrator.max_spend_micros` enforcement in `internal/orchestrator/tool_loop.go`.
- **Go 1.26 Idioms & Error Discipline**:
  - Wrap errors with `%w`, inspect with `errors.Is`/`errors.As` (`errorlint`), and never return `nil` on non-nil `err` (`nilerr`).
  - Pass `ctx context.Context` first; close HTTP bodies and SQL rows and check `rows.Err()` (`noctx`, `bodyclose`, `sqlclosecheck`, `rowserrcheck`).
  - Use Go 1.26 idioms (`any`, `for i := range n`, `slices`/`maps`, `min`/`max`, `strings.Cut`, `wg.Go`).
  - Every `//nolint` must name linter(s) + rationale (`//nolint:errcheck // reason`); never suppress `gosec`/`bodyclose`/`noctx` without review.
- **Complexity Caps (`.golangci.yml`)**: `gocyclo <= 18`, `nestif <= 6`, `funlen <= 140` lines / `<= 90` statements, `dupl <= 120`.
