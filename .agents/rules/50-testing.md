---
trigger: glob
globs: "**/*_test.go, tests/**, web/src/**/*.test.*"
description: "Go and frontend testing discipline: table-driven subtests, race safety, synthetic fixtures, repo conformance parity, and coverage floor."
---

# Testing Standards

- **Stdlib Table-Driven Structure**:
  - Prefer stdlib `testing` with table-driven `t.Run(tc.name, ...)` subtests covering happy paths, error paths, edge cases, and security/fail-closed boundaries.
  - Call `t.Parallel()` on independent tests and subtests whenever state is isolated.
  - Mark every test helper taking `*testing.T`/`testing.TB` with `t.Helper()` as its first statement (`thelper`).
- **Modern Go Test Primitives (`usetesting`)**:
  - Use `t.Context()` (not `context.Background()`), `t.TempDir()`, `t.Setenv(...)`, and `t.Cleanup(...)`.
  - Avoid `time.Sleep` for synchronization or cooldowns; use channels, `sync.WaitGroup`, short bounded polling with `t.Context()`, and injectable clocks (`ReliabilityManager.SetNowFunc`, `GatewayServer.SetNowFunc`, `Limiter.SetNowFunc`).
- **Race Detector & Cache-Free Runs**:
  - Always run Go tests with `-race -count=1` on modified packages before handoff.
  - `internal/router` and `internal/server` enforce strict zero-suppression `goleak.VerifyTestMain(m)`: register `t.Cleanup` for `gw.Shutdown`, `rm.Close`, `lb.Close`, and `rf.Close()` (never `rf.Client().Close()`, which leaks `RedisFabric.mutationClient`), close all `httptest.Server`, HTTP response bodies, and SQL rows, and never add `goleak.IgnoreTopFunction` for GoRoute goroutines.
- **Synthetic Non-Secret Fixtures (`.gitleaks.toml`)**:
  - Never commit realistic API keys, JWTs, PEM blocks, or bearer tokens in test files. Construct synthetic fixtures dynamically at runtime or use clearly non-secret placeholders that pass `make security-pr` (`gitleaks` / `Semgrep`).
- **Memory & Postgres Conformance Parity**:
  - Any `internal/storage/` `Repository` change must test both Memory and Postgres implementations (run `make test-postgres` when Docker/PostgreSQL is available).
  - Run `./tests/guardrails/...` when touching inference, MCP, A2A, or guardrail logic; run `pkg/gateway` tests (`TestPublicAPISurfaceHasNoInternalTypeLeaks`) when touching SDK code.
- **Coverage & Honest Reporting**:
  - Maintain the handwritten coverage floor (`>= 70.0%` across non-generated packages) and never delete assertions to force green tests.
  - For frontend tests (`web/src/**/*.test.*`), run `cd web && npm run typecheck && npm run lint -- --quiet && npm test` with Vitest and ESLint.
  - Report exact commands run and explicitly note any live suites skipped due to unavailable Docker, PostgreSQL, Redis, or Playwright services.
