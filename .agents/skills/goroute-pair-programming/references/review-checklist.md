# Pair Programmer 10-Point Checklist & Templates

## 10-Point Independent Review Checklist

Every Reviewer audit must verify all 10 items against the full `git diff` and live command outputs:

1. **Batch Scope & Hygiene**: Only assigned batch files modified; zero drive-by refactors, debug leftovers, or stray untracked files.
2. **Core Invariants (`AGENTS.md`)**: `CGO_ENABLED=0` buildable, `int64` micro-dollar math only (zero `float64` accounting), outbound HTTP via `internal/security/network`, fail-closed tenancy/tri-state allowlists (`nil` vs `[]`), and zero hand-edited generated artifacts.
3. **Security, Auth & Redaction (`20-security-and-auth.md`)**: OIDC-only federation preserved, no leaked backend errors or `storage_path`, Vault AAD/KEK & HKDF intact, CSP/CSRF/CORS headers preserved, `internal/redaction` used on error/log paths.
4. **Contracts, Schemas & Storage Parity (`30-contracts-and-storage.md`)**: OpenAPI/MCP specs regenerated via `make specgen`, `0002+` paired migrations with no `BEGIN;`/`COMMIT;`, Memory + Postgres repository parity maintained, `{org:<id>}` Redis Cluster Lua hash tags intact.
5. **Go Safety, Concurrency & Errors (`10-go-architecture.md`)**: Errors wrapped with `%w` and checked via `errors.Is`/`errors.As`, `ctx` first, HTTP bodies & SQL rows closed (`rows.Err()` checked), worker/streaming goroutines panic-isolated, non-reentrant callbacks/clocks never called under locks (e.g., `rm.mu`), `context.WithoutCancel` bounded with timeouts, no goroutine/lock leaks, nil/slice aliasing safe.
6. **Performance & Complexity Bounds**: Router hot paths stay zero-alloc / bounded; functions respect `.golangci.yml` caps (`gocyclo <= 18`, `nestif <= 6`, `funlen <= 140/90`); UI changes stay within `check-budget.mjs` limits.
7. **Tests & `-race` Verification (`50-testing.md`)**: Focused table-driven tests added/updated, `t.Helper()`/`t.Context()` used, `-race -count=1` passes, zero-suppression `goleak` cleanliness (`0` GoRoute ignores; `Close()`/`Shutdown()`/`rf.Close()` registered), no weakened assertions, skipped live suites explicitly reported.
8. **Docs, Godoc & Generic Comments (`60-documentation.md`)**: Exported symbols have `revive:exported` + `godot` comments, zero PR/audit/task IDs or historical migration chatter in code comments, Knowledge Graph node caps and links valid.
9. **Secret Hygiene**: Zero real or realistic API keys/tokens/credentials in code, tests, or docs; `make security-pr` (`gitleaks`, Semgrep OSS, `govulncheck`, `gosec`, `npm audit`) reports `0` leaks/blocking issues.
10. **Independent Verification**: Reviewer independently re-ran the batch's static, lint, test, and build checks and verified exact exit codes and outputs.

---

## Writer Handoff Packet Template

```markdown
## Writer Handoff Packet — Batch <ID>

### Files Changed
- `path/to/file` — concise summary of change

### Key Design Choices
- Bullet 1
- Bullet 2

### Commands Run & Outputs
- `<command>` → `PASS` (exact summary/counts)

### Edge Cases & Skipped Checks
- Edge case to inspect closely
- Skipped live checks (if any) and reason
```

---

## Reviewer Verdict Template

```markdown
## Reviewer Audit — Batch <ID> (Round <1|2>)

### 10-Point Checklist
- [x] 1. Scope & Hygiene — ...
- [x] 2. Core Invariants — ...
...
- [x] 10. Independent Verification — ...

### Independent Commands Executed
- `<command>` → `<exit code & concise output>`

### Findings
- None (or numbered `[BLOCKING]` / `[NIT]` items with `file:line` and concrete fix)

VERDICT: APPROVED | CHANGES_REQUESTED
```
