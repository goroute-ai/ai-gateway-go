# GoRoute AI Gateway — Agent Entrypoint

Single-binary Go service and embeddable SDK (`pkg/gateway/`) routing inference, MCP, and A2A traffic across upstream model providers. Dependencies point inward:

`cmd/* → internal/server → internal/router/adapters → internal/domain` (Layer 3 → Layer 2 → Layer 1 → Layer 0).

Treat runtime code and tests as authoritative over prose.

## Core Invariants

1. **Pure Go (`CGO_ENABLED=0`)**: All binaries and packages compile cleanly without Cgo on Linux, macOS, and Windows.
2. **Exact Integer Micro-Dollar Accounting**: All prices, spend, budgets, and leases use `int64` micro-dollars (`$1.00 = 1,000,000 µ$`) with integer pico-dollar intermediates in `internal/finops/`. Never use `float64` for financial math.
3. **SSRF-Protected Egress**: Route every outbound HTTP/HTTPS call (providers, webhooks, OTLP, SIEM, OIDC, media) through `internal/security/network`. Never use `http.DefaultClient`.
4. **Fail-Closed Multi-Tenant Security**: Preserve tenant isolation, RBAC boundaries, and tri-state allowlists (`nil`/`null` = Inherit vs `[]` = Deny All). Auth, RBAC, quota, and guardrail errors fail closed unless explicitly configured otherwise.
5. **Never Hand-Edit Generated Artifacts**:
   - OpenAPI DTOs (`internal/openapi/*`), MCP types (`internal/mcp/spec/*`), Knowledge Graph (`docs/graph.{json,md}`), and Claude mirrors (`.claude/{rules,skills}/*`) → `make specgen`.
   - A2A protobufs (`internal/a2a/pb/*`) → `docs/specs/a2a/v1.0/generate.go`.
   - Embedded UI (`internal/ui/dist/*`) → `make ui-build`.
   - Model catalog (`internal/modelcatalog/catalog.json.gz`, 235 models) → `make catalog-sync` (`-check` to verify).
6. **Secret Hygiene**: Never log, print, or commit real/realistic secrets—even in tests (fixtures must pass `gitleaks`). Keep `config.Default()` secret-free; scrub via `internal/redaction`.
7. **Honest Verification**: Report exact commands run and any skipped live suites (Postgres, Redis, Docker, Playwright).

## Pair Programming

Non-trivial code, schema, contract, UI, or doc changes use one Writer plus one independent read-only Reviewer:
- Writer implements one atomic batch and hands off changed files, commands + outputs, and risks.
- Reviewer never edits source; applies the 10-point checklist, re-runs checks independently, and returns `VERDICT: APPROVED` or `CHANGES_REQUESTED` (`file:line`, max two rounds).
- Commit only after approval (`goroute-pair-programming`).

## Codebase Knowledge Graph

- **Root map & hubs:** [`docs/README.md`](docs/README.md) (`docs/hubs/*.md` → atomic `docs/nodes/<domain>/*.md` leaves).
- **Instant lookup:** `make nav ARGS="--file <path> --hops 0"` (default `--hops 0`; add `--hops 1` only when needed; also `--topic <query>`, `--pkg <pkg> --rdeps`).
- **Machine index:** `docs/graph.json` (`make specgen`) — machine-only; never read whole.

## Rules & Procedural Skills

- **Domain rules:** [`.agents/rules/`](.agents/rules/) (`10`–`60`, loaded by glob; invariants above are always on).
- **Skills:** [`.agents/skills/`](.agents/skills/) — 8 runbooks indexed in [`.agents/README.md`](.agents/README.md).
- **Claude Code:** `CLAUDE.md` imports this file; `.claude/{rules,skills}/` are generated from `.agents/` by `make specgen` (do not edit).
- **Directory guides:** [`web/AGENTS.md`](web/AGENTS.md), [`migrations/AGENTS.md`](migrations/AGENTS.md), [`pkg/gateway/AGENTS.md`](pkg/gateway/AGENTS.md).

## Top Commands

| Goal | Command |
| --- | --- |
| Check Go formatting | `gofmt -l .` (`gofmt -w <files>` to format) |
| Static analysis | `go vet ./...` |
| Full-repo Tier-A lint | `make lint-tier-a` |
| Pre-PR security scan | `make security-pr` *(Semgrep OSS, gitleaks, govulncheck, gosec, npm audit)* |
| Contracts, MCP, graph & mirrors | `make specgen` |
| Graph lookup | `make nav ARGS="--file <path> --hops 0"` |
| Agent tooling tests | `make test-agent-tools` |
| Unit & guardrail tests | `go test -race -count=1 ./internal/... ./pkg/... ./cmd/... ./tests/guardrails/...` |
| Live Postgres/Redis tests | `make test-postgres` *(auto-provisions Docker PG 16 + Redis 8)* |
| Strict live E2E | `make test-e2e-strict` *(no skips; auto-provisions Docker deps)* |
| Operator Web UI E2E | `make test-ui-e2e` *(Headless Chromium + CSP + axe-core WCAG AA)* |

Run narrow tests first, then the applicable verification tier (`goroute-verification-gate`). Avoid `make release-check` on a dirty worktree. Preserve unrelated changes and report skipped live suites honestly.
