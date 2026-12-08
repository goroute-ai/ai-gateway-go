---
name: goroute-navigate
description: >-
  Navigate GoRoute AI Gateway's Atomic Knowledge Graph (docs/README.md, docs/hubs/, docs/graph.json) and Go package dependency DAG using `make nav` (`cmd/specgen nav`) for minimal-token codebase orientation.
  Use when starting an unfamiliar task, tracing a request path, checking package blast radius, or locating exact docs, tests, rules, and skills for a file.
  Do not use for executing migrations, contract regeneration, or UI builds directly (use the dedicated domain skills instead).
---
<!-- Generated from .agents/skills/goroute-navigate/SKILL.md by make specgen; DO NOT EDIT. -->
# GoRoute Knowledge Graph Navigation

Orient in `~1,000–2,500` tokens instead of scanning broad directories or reading monolithic prose.

## Step 1: Query `docs/graph.json` First

Run the pure-Go Knowledge Graph CLI via `make nav` (backed by `go run ./cmd/specgen nav` against `docs/graph.json`):

```bash
# One exact doc node for a file (default --hops 0; ~1-1.5K tokens):
make nav ARGS="--file internal/storage/postgres_spend_audit.go"

# Optional 1-hop neighbors, bounded to 5 by default:
make nav ARGS="--file internal/storage/postgres_spend_audit.go --hops 1 --limit 5"

# Include exact test paths only when you need them:
make nav ARGS="--file internal/storage/postgres_spend_audit.go --tests"

# Search nodes by topic keyword:
make nav ARGS='--topic "circuit breaker"'

# Inspect a Go package and its reverse dependents (blast radius before refactoring):
make nav ARGS="--pkg internal/domain --rdeps"

# Machine-readable output for scripts:
make nav ARGS='--file internal/router/reliability.go --json'
```

The CLI warns when the linked node bodies would exceed ~2,500 tokens. Prefer the default `--hops 0`; add `--hops 1` only when the exact node's `## Neighbors` is insufficient.

If `docs/graph.json` is not generated yet, run `make specgen` or fall back to Step 2.

## Step 2: Traverse Root → 1 Hub → 1–2 Leaf Nodes

1. Read [`docs/README.md`](../../../docs/README.md) to pick **one** of the 6 domain hubs under `docs/hubs/` (`platform`, `routing-and-providers`, `security-and-identity`, `finops-and-storage`, `protocols-and-sdk`, `operations`).
2. Follow links to the exact leaf node(s) in `docs/nodes/<domain>/*.md` (each `<= 6 KB` / `<= 160` lines).
3. Jump directly to the `code_paths`, `tests`, `rules`, and `skills` listed in the leaf node's frontmatter.

## Step 3: Verify Against Authoritative Sources of Truth

Treat docs as navigation, never proof of runtime behavior. Verify in order:
1. **Runtime code & colocated `*_test.go`** in the package identified by `code_paths` / `tests`.
2. **HTTP & protocol specs:** `docs/openapi/*.openapi.yaml`, `docs/specs/mcp/*/schema.yaml`, `cmd/specgen/routes.go`.
3. **Config keys & defaults:** `internal/config/` (`config.go`, `types_*.go`, `defaults.go`, `env.go`, `validate.go`) and `configs/config.example.yaml`.
4. **Schema & repos:** `migrations/0001_initial_schema.up.sql` (+ `0002+`) and `internal/storage/repository.go`.
5. **Operator Web UI:** `web/src/views/` and `web/src/api/` (never `internal/ui/dist/`).

## Step 4: Request-Plane Quick Map

- **Data Plane (`/v1/*`):** `internal/server/` (middleware, auth, RBAC) → `internal/validation/` → `internal/guardrails/` → `internal/cache/` → `internal/ratelimit/` → `internal/router/` → `internal/adapter/<provider>/` (via `internal/security/network/`) → `internal/finops/` → `internal/observability/` + `internal/redaction/`.
- **Control Plane (`/admin/v1/*`, `/auth/*`, `/scim/v2/*`):** `internal/server/handlers_{admin*,sso,scim}.go` → `internal/controlplane/` / `internal/scim/` / `internal/auth/` → `internal/storage/` → `internal/audit/`.
- **Agentic Hub (`/mcp*`, `/a2a*`):** `internal/mcp/`, `internal/a2a/`, `internal/orchestrator/`.
