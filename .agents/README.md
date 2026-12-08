# `.agents/` — GoRoute AI Gateway Coding-Agent Configuration

Open **`.agents/` + `AGENTS.md` + Agent Skills (`agentskills.io`)** configuration. `AGENTS.md` is the canonical always-on entrypoint for Antigravity, Codex, Cursor, GitHub Copilot, Kilo, and Claude Code (`CLAUDE.md` → `@AGENTS.md`). Claude Code consumes generated `.claude/rules/` and `.claude/skills/` mirrors; it does not read `.agents/` directly.

## Directory Layout

```text
.agents/
├── README.md                          # This index
├── rules/                             # 6 domain rules (<= 3 KB each; loaded by glob)
│   ├── 10-go-architecture.md          # [glob: **/*.go, go.mod]
│   ├── 20-security-and-auth.md        # [glob: auth, security, server, guardrails, redaction, config]
│   ├── 30-contracts-and-storage.md    # [glob: openapi, specs, migrations, storage, ratelimit]
│   ├── 40-operator-web-ui.md          # [glob: web/**, internal/ui/**, tests/ui-e2e/**]
│   ├── 50-testing.md                  # [glob: **/*_test.go, tests/**, web/src/**/*.test.*]
│   └── 60-documentation.md            # [glob: docs/**, **/*.md, .agents/**, **/doc.go]
└── skills/                            # 8 procedural runbooks (<= 6 KB SKILL.md; on-demand)
    ├── goroute-pair-programming/      # Writer/Reviewer loop + references/review-checklist.md
    ├── goroute-navigate/              # Knowledge Graph lookup (`make nav` / `cmd/specgen nav`)
    ├── goroute-add-provider/          # OpenAPI-first provider onboarding + touchpoints checklist
    ├── goroute-openapi-contract/      # OpenAPI 3.1 + 5-release MCP specgen workflow
    ├── goroute-db-migration/          # 0002+ paired SQL migrations, repo parity & Lua slots
    ├── goroute-operator-ui/           # gen:types, React SPA build, CSP, budget & Playwright E2E
    ├── goroute-go-review/             # Go 1.26 refactoring, safety/concurrency, godoc & Examples
    └── goroute-verification-gate/     # Multi-tier verification gates + scripts/verify_tier0.sh
```

## 3-Tier Progressive Disclosure

1. **Tier 1 — Boot (~1,000 tokens):** [`AGENTS.md`](../AGENTS.md) carries the seven invariants, the pair-programming contract, the knowledge-graph entry, and the command table. Thin folder guides live in [`web/AGENTS.md`](../web/AGENTS.md), [`migrations/AGENTS.md`](../migrations/AGENTS.md), and [`pkg/gateway/AGENTS.md`](../pkg/gateway/AGENTS.md).
2. **Tier 2 — Scoped Rules (`.agents/rules/`):** *What must be true.* Domain rules `10`–`60` load only when matching file globs are touched.
3. **Tier 3 — Procedural Skills (`.agents/skills/`) & Knowledge Graph (`docs/`):** *How to execute.* Skills load on demand and never copy-paste static rules; orient in `~2.5K–3.5K` tokens via [`docs/README.md`](../docs/README.md) or `make nav`.

## Rules (`6`)

| Rule | Trigger | Owns |
| --- | --- | --- |
| `10-go-architecture.md` | `glob` | Inward `depguard` layers, `pkg/gateway/` isolation, router hot path, Go 1.26 idioms, errors, complexity caps |
| `20-security-and-auth.md` | `glob` | OIDC-only federation, tri-state allowlists, SSRF/BaseURL/media, Vault AAD/KEK & HKDF, CSP/CSRF/redaction, guardrails |
| `30-contracts-and-storage.md` | `glob` | OpenAPI (`124` paths) & MCP parity, `0001` baseline, Memory/Postgres parity, Redis Cluster Lua slots, 16-shard gauges, TLS |
| `40-operator-web-ui.md` | `glob` | `go:embed` dist parity, strict CSP, bundle budgets (`700/185 KB`), in-memory keys + CSRF, `gen:types`, Playwright/WCAG AA |
| `50-testing.md` | `glob` | Table-driven tests, `t.Parallel`/`t.Helper`/`t.Context`, `-race`, synthetic fixtures, Postgres conformance, `>= 70%` floor |
| `60-documentation.md` | `glob` | Atomic Knowledge Graph node format & byte/line caps, generic present-tense comments, `revive:exported` + `godot`, `make specgen` |

## Claude Code Mirrors

Claude Code reads `CLAUDE.md`, `.claude/rules/*.md`, and `.claude/skills/`. `make specgen` generates those from the canonical `.agents/` tree:

- `.agents/rules/<name>.md` → `.claude/rules/<name>.md` (`globs` becomes `paths`);
- `.agents/skills/<name>/**` → `.claude/skills/<name>/**`.

Both directories are committed and CI-checked with `git diff --exit-code -- .claude/`. Edit `.agents/` only.

## Skills (`8`)

| Skill | Purpose | Bundled Assets |
| --- | --- | --- |
| `goroute-pair-programming` | Run Writer + Independent Read-Only Reviewer loop | `references/review-checklist.md` |
| `goroute-navigate` | Minimal-token Knowledge Graph & Go DAG traversal | `make nav` (`cmd/specgen nav`) |
| `goroute-add-provider` | Integrate a new first-class upstream LLM provider | `references/provider-touchpoints.md` |
| `goroute-openapi-contract` | Update OpenAPI/MCP contracts & verify `make specgen` | — |
| `goroute-db-migration` | Author `0002+` paired migrations, repos & Lua scripts | — |
| `goroute-operator-ui` | Run `gen:types`, build, budget-check & E2E-test UI | — |
| `goroute-go-review` | Audit Go safety, concurrency, idioms, godoc & Examples | `references/{safety-and-concurrency,testing-and-modernize,godoc-and-examples}.md` |
| `goroute-verification-gate` | Execute Tier 0–3, live PG/Redis, UI & Docker suites | `scripts/verify_tier0.sh` |

## Pair Programmer Loop

```text
Coordinator (atomic batch) ─▶ Agent 1: Writer (code + targeted tests + Handoff Packet)
                                   │
                                   ▼
                              Agent 2: Independent Read-Only Reviewer (10-Point Checklist + live checks)
                                   ├─ CHANGES_REQUESTED (max 2 rounds) ─▶ Agent 1
                                   └─ VERDICT: APPROVED ─▶ Coordinator commits / closes batch
```

Keep machine-local overrides in `.agents/local/` or `.agents/*.local.md` (gitignored via [`.gitignore`](../.gitignore)).
