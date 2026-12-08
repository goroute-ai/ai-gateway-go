---
trigger: glob
globs: "**/*.go, go.mod"
description: "Go 1.26 architecture, inward layer boundaries, SDK isolation, router hot-path limits, and code quality standards."
---

# Go Architecture & Code Quality

- **Inward Layers (`depguard`)**: Dependencies point inward to `internal/domain/` (pure types/errors/interfaces); zero transport, storage, or provider imports there.
- **SDK Isolation (`pkg/gateway/`)**:
  - Never expose `internal/*` in exported signatures (`TestPublicAPISurfaceHasNoInternalTypeLeaks`); keep `pkg/gateway/client/` free of `internal/` imports.
  - Preserve fail-closed `WithPostgres` prod defaults, `WithLogger` `ContextHandler` wrapping, and `WithRemote` logger isolation.
- **Router Hot Path (`internal/router/`)**:
  - Keep single-tier fast paths zero-alloc and Stage 1+2 non-embedding routing `< 500 µs` P99 in memory (`< 2 ms` w/ Redis).
  - Preserve lone-deployment cooldowns, priority step-downs, fallback chains (`context_window_fallbacks`, `content_policy_fallbacks`, `fallback_targets`), PTU sharing, and `PriorityScheduler` bounds.
  - Isolate panics (`recover()` + `redaction.ScrubString` + `HedgePanicCount`) in hedged workers, late drains, and `StreamTextCompletion` goroutines, sending exactly one result to avoid deadlocks.
  - Call `LoadBalancer.Close()`/`ReliabilityManager.Close()`, never call `ReliabilityManager.now()` (`SetNowFunc`) under `rm.mu`, bound detached spend (`context.WithTimeout(context.WithoutCancel(ctx), ...)`), and preserve idempotent `GatewayServer.Shutdown` order (`WaitHedgeDrains` -> `reliability.Close` -> `waitWorkers` -> `spendWorker.Stop` -> `softBudgetNotifier.Wait` -> `auditSIEMSink.Close` -> `telemetry.Shutdown` -> `ownedCacheRedis.Close`).
  - Graceful degradation (`gateway.routing.signal_degraded`) applies **only** to adaptive signals/affinity—never auth, RBAC, or quotas.
- **Capabilities, Adapters & Observability**:
  - Preserve tri-state capabilities (`supported`, `unsupported`, `unknown`); never downgrade `unknown` unverified. Pricing history is append-only.
  - Back adapters (`internal/adapter/<provider>/`) with generated OpenAPI DTOs, W3C `traceparent`, and bounded reads.
  - Keep `internal/observability/` pure OTLP/HTTP 3-signal (`gateway.*`, `gen_ai.*`, `otel.logs.min_level: info`; no `/metrics`); preserve `orchestrator.max_spend_micros` in `internal/orchestrator/tool_loop.go`.
- **Go 1.26 Idioms & Caps**:
  - Wrap errors with `%w`, inspect via `errors.Is`/`errors.As` (`errorlint`), never return `nil` on non-nil `err` (`nilerr`), pass `ctx` first, close HTTP bodies/SQL rows + check `rows.Err()` (`noctx`, `bodyclose`, `sqlclosecheck`, `rowserrcheck`).
  - Use Go 1.26 idioms (`any`, `for i := range n`, `slices`/`maps`, `min`/`max`, `strings.Cut`, `wg.Go`); `//nolint` requires linter + rationale (never suppress `gosec`/`bodyclose`/`noctx` without review). Caps: `gocyclo <= 18`, `nestif <= 6`, `funlen <= 140/90`, `dupl <= 120`.
