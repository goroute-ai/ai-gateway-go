---
name: goroute-go-review
description: >-
  Run deep Go 1.26 code review, refactoring, safety and concurrency auditing, godoc polishing, and runnable Example* verification across GoRoute AI Gateway.
  Use when refactoring Go packages, auditing concurrency/nil/slice safety, fixing golangci-lint findings, or documenting pkg/gateway and internal packages.
  Do not use for frontend-only or SQL-only edits.
---
<!-- Generated from .agents/skills/goroute-go-review/SKILL.md by make specgen; DO NOT EDIT. -->
# GoRoute Go 1.26 Review, Refactoring & Godoc Workflow

Follow [`.agents/rules/10-go-architecture.md`](../../rules/10-go-architecture.md), [`.agents/rules/50-testing.md`](../../rules/50-testing.md), and [`.agents/rules/60-documentation.md`](../../rules/60-documentation.md). Adapted from [`samber/cc-skills-golang`](https://github.com/samber/cc-skills-golang) (MIT License).

## Step 1: Audit Control Flow, Safety & Concurrency

Load [references/safety-and-concurrency.md](./references/safety-and-concurrency.md) when reviewing non-trivial logic or concurrent paths:
1. Flatten nested conditionals with early returns; remove redundant `else` after `return`/`break`/`continue`; keep functions inside `.golangci.yml` complexity bounds.
2. Check for typed-nil interfaces, unsafe type assertions, slice `append` aliasing, and nil-map writes (preserving tri-state `nil` vs `[]` allowlists on auth/RBAC structs).
3. Verify integer micro-dollar arithmetic (zero `float64`), checked narrowing casts, and zero `defer` inside loops.
4. Confirm every goroutine has explicit cancellation/join (`ctx.Done()`, `sync.WaitGroup`, `errgroup`), locks never wrap I/O or callbacks (including `ReliabilityManager.now()` under `rm.mu`), and HTTP bodies + SQL rows are closed (`rows.Err()` checked).
5. Verify panic isolation (`recover()` + `redaction.ScrubString`) in detached/worker/streaming goroutines with non-blocking error-channel sends (`select { case ch <- ...: default: }`) or guaranteed single-send defers so cleanup never deadlocks, and bound every `context.WithoutCancel(ctx)` with `context.WithTimeout` + `defer cancel()`.
6. Enforce zero-suppression `goleak.VerifyTestMain` discipline in `internal/router` and `internal/server`: clean up with `Close()` / `Shutdown()` and `rf.Close()` (never `rf.Client().Close()`).

## Step 2: Modernize Idioms & Harden Tests

Load [references/testing-and-modernize.md](./references/testing-and-modernize.md):
1. Apply Go 1.26 stdlib idioms (`any`, `for i := range n`, `slices`/`maps`, `min`/`max`, `strings.Cut`, `wg.Go`, `http.Status*`).
2. Add or refine stdlib table-driven `t.Run` subtests using `t.Parallel()`, `t.Helper()`, `t.Context()`, `t.TempDir()`, `t.Setenv()`, and `t.Cleanup()`—zero flaky `time.Sleep` waits and zero realistic secret literals.

## Step 3: Polish Godoc, `doc.go` & Runnable `Example*` Tests

Load [references/godoc-and-examples.md](./references/godoc-and-examples.md):
1. Ensure every exported symbol starts its comment with the identifier name, ends sentences with a period (`revive:exported`, `godot`), and explains intent, units (`µ$`, ms), concurrency safety, `Close()`, and sentinel `Err*` errors.
2. Ensure every modified package has a clean `doc.go`, zero PR/audit/task IDs or historical migration chatter in comments, and zero `internal/` leaks in `pkg/gateway/` godoc.
3. Add compile-checked `Example*` functions for new or major `pkg/gateway/` and `pkg/gateway/client/` entrypoints.

## Step 4: Verify Clean Build, Docs & Lint

```bash
gofmt -l .
go vet ./...
make lint-tier-a
golangci-lint run --new-from-rev=HEAD ./...
go doc ./pkg/gateway ./pkg/gateway/client
go test -race -count=1 ./<modified-packages>/...
```

When touching `pkg/gateway/`, always run `go test -race -count=1 ./pkg/gateway/...` (`TestPublicAPISurfaceHasNoInternalTypeLeaks`). If package structure or public symbols changed, update the affected `docs/nodes/` leaf node(s) and run `make specgen`.
