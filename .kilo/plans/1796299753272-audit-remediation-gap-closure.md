# GoRoute Audit Remediation — Doc Check and Gap-Closure Plan

**Status:** implementation-ready after R0 decisions below
**Authoritative branch:** `fix/audit-remediation-remaining` in `/Users/qaadir/Desktop/dev/ai-gateway-go-audit-remediation`
**Baseline of `main` at review time:** `0acaf76` (`origin/main` identical)
**Reviewed consolidation tip:** `5943375` (`wip(batches): add lease-backed batch job foundation`)
**Reference audit:** `.tmp/GOROUTE_CODEBASE_AUDIT.md`

---

## 1. Verified current state (2026-12-03)

| Fact | Evidence |
| --- | --- |
| M01–M09 are merged to `main` | `main == origin/main == 0acaf76`; PRs `#262`–`#271` all `MERGED` (verified with `gh`) |
| M10–M22 exist on one branch | `origin/main..fix/audit-remediation-remaining` = `790460f` … `5c4fa58` (matches the plan's progress log SHAs) |
| M23 is present but WIP/broken | `5943375` tip; `internal/storage/postgres_batch_jobs.go:75-80` contains the `UPDATE batches b SET …` clause twice (invalid SQL); no worker, no callers, no tests |
| `fix/gateway-hardening` is a parallel/older lineage | `7fcedad` (M10–M15 lineage, no M16+), plus **staged** M16 files; it is not the consolidated branch |
| The current worktree is not on the consolidation branch | `git branch --show-current` → `fix/gateway-hardening`; staged files are M16 stream-accounting files |
| No remote remediation branch | `git ls-remote --heads origin fix/audit-remediation-remaining` and `fix/gateway-hardening` are empty |
| Epic #229 is corrected to consolidated delivery | Body says “all remaining M10–M34 work … on `fix/audit-remediation-remaining` … one consolidated pull request” |
| Epic #236 checkbox is stale | Issue `#236` is `CLOSED` and PR `#271` is merged, but the epic still shows `- [ ] #236` |
| Consolidated branch checks | `go build ./...`, `go vet ./...`, and the full race suites pass; `go generate` produces no drift; `gofmt -l .` reports `internal/storage/postgres_quota_recovery_live_test.go` |

**Conclusion:** the plan's “Current state” section is a snapshot from before M01–M09 merged and before the branch split. It is no longer a description of the repo.

---

## 2. Doc-check verdict

### 2.1 The main plan

| Claim in the plan | Reality | Verdict |
| --- | --- | --- |
| Baseline `acdc9ce…`; local and live `main` match | `main` is now `0acaf76` (M01–M09 merged) | **Stale** |
| `fix/gateway-hardening` has six M01–M06 commits at `2f391b6` | `2f391b6` is M06; the branch is now `7fcedad` with a different M10–M15 lineage + staged M16 | **Stale** |
| Uncommitted M07 gRPC work is in that worktree | Staged work is M16 stream accounting | **Stale** |
| Epic #229 describes a consolidated PR on `fix/gateway-hardening` | Epic now names `fix/audit-remediation-remaining` | **Stale** |
| “No remediation PR or remote remediation branch exists” | PRs `#262`–`#271` are merged; the consolidation branch is local-only | **Half-stale** |
| Decision 1: focused PRs on `fix/audit-remediation` | Decision 11 and the epic select one consolidated PR on `fix/audit-remediation-remaining` | **Contradiction** |
| Progress log M10–M22 SHAs | Match the consolidation branch exactly | **Accurate** |
| M23 “unchecked” | A WIP commit exists (`5943375`) and is broken | **Understated** |
| M13 “includes cursor-safe pruning” | `PruneAuthInvalidationEventsBefore` exists but is never called; cursors are never cleaned | **Overstated** |
| M19 design: per-event `pg_advisory_xact_lock` + `COUNT(*)` | Implemented exactly; this is a scalability defect, not just a design note | **Needs redesign** |
| M21 “bounded durable admission” | Implemented, but no delivered-row retention and the same lock/count pattern | **Incomplete** |
| Migration count `51` numbered `0001`–`0052` | There are 52 up files numbered `0001`–`0053` (0009 unused) | **Stale** |
| Live gates passed for M10–M22 | Claimed in the progress log; not independently re-run in this review | **Unverified here** |

### 2.2 The tasks markdown

The tasks file is **materially stale**:

- It checks only T01–T15. The plan progress log and the consolidation branch include M16–M22.
- It describes T16–T22 as open even though commits `c5080c6` (M16), `3b0c21c` (M17), `8c6a330` (M18), `e90c4b9`/`c479de6` (M19), `91afb20` (M20), `2df44a1` (M21), `5c4fa58` (M22) exist and pass the local suites.
- It says T23 is open; a WIP commit exists and is broken.
- It says “single consolidated PR … 34 atomic milestone commits”; that is consistent with Decision 11, but not with Decision 1.

Recommended action: make the plan the single source of truth and either (a) regenerate the tasks checklist from the plan, or (b) mark the tasks file as superseded.

### 2.3 The answer to “are all issues addressed?”

**No.** The correct status is:

- **M01–M09:** implemented, merged, and verified by PR CI.
- **M10–M22:** implemented on the consolidation branch and locally green, but **not releasable as-is**; the review found nine defects introduced or left by that work (Section 3).
- **M23:** WIP and non-functional (invalid SQL, no worker, no callers, no tests).
- **M24–M34:** not started.
- **Documentation/status:** stale in the plan, tasks file, and epic.

The plan's milestone coverage of the original audit findings is otherwise complete: every `AUTH-*`, `DEP-*`, `EGR-*`, `PROTO-*`, `GR-*`, `VAULT-*`, `AUDIT-*`, `PR-*`, `Q-*`, and `A-*` finding from `.tmp/GOROUTE_CODEBASE_AUDIT.md` maps to a milestone. The gap is **post-remediation correctness and operations**, not missing original findings.

---

## 3. Remaining defects (new audit findings)

These are defects in the remediation code, not in the original audit report.

| ID | Severity | Location | Evidence / impact | Required fix |
| --- | --- | --- | --- | --- |
| R-01 | **P0** | `internal/router/deployment_budgets.go:77,318-324` | `localReceipts[org:eventID]` grows forever; one entry per spend event, no bound/TTL. Long-running pods will OOM. | Bound with LRU/TTL; drop local receipts when the Redis receipt exists; add a cap test. |
| R-02 | **P0** | `internal/ratelimit/limiter.go:608`, `internal/ratelimit/descriptors.go:450`, `internal/server/server.go:242-244` | `beginQuotaRecovery` writes Postgres **before** the Redis check on every admission. Postgres becomes a hard data-plane dependency; 2 writes/request. `quota_recovery_operations` is never pruned. | Journal only when a multi-stage admission can actually be left partial (legacy + global), make the mode configurable, and prune completed rows. Prefer collapsing the legacy/global path into one idempotent script if slot alignment allows. |
| R-03 | **P1** | `internal/ratelimit/recovery.go:32-41`, `:125` | Plans are created with `LeaseUntil: now`; the 1s sweeper can claim an in-flight admission, compensate it, and then the admission fails closed with leaked concurrency slots. | Set `LeaseUntil = now + recoveryGrace`; claim only stale plans; treat “already completed” as idempotent success. |
| R-04 | **P1** | `internal/ratelimit/recovery.go:157-195`; `rollback_global.lua`; `descriptorQuotaRecoveryStep` | Compensation is unconditional: a plan can decrement global/descriptor TPM that this request never incremented, stealing other requests' budget. | Write a per-stage **acquire receipt** inside the same Lua script as the increment; compensate only stages whose receipt matches the operation ID. |
| R-05 | **P1** | `internal/server/stream_accounting.go:67-110`; `internal/storage/postgres_stream_accounting.go:140-186` | Recovery commits `abandoned` first and enqueues the spend event afterwards; a crash between the two loses billing. Recovered cost is `session.CostMicros` (usually 0). Tables are never pruned. | Enqueue the idempotent spend event first, then mark abandoned (or do both in one transaction). Compute conservative cost or mark `PricingStatusUnrecorded`. Add retention for settled/abandoned sessions. |
| R-06 | **P1** | `internal/storage/postgres_spend_audit.go:39-84`; `internal/storage/postgres_audit_siem_outbox.go:16-57` | Every event takes a global advisory lock and runs `COUNT(*)` over up to `channel_buffer_size` (default 16384) / `max_queue_size` rows. All replicas serialize; audit and spend paths become a bottleneck. | Reserve capacity with an O(1) gauge row updated in the same transaction (increment on insert, decrement on delivered/dead-letter, periodic reconciliation), or batch enqueues. Add a multi-replica load test. |
| R-07 | **P1** | `internal/auth/rotation.go:493-501`; `internal/auth/invalidation_replay.go:713-738`; `internal/storage/postgres_auth_invalidation.go:164-172` | Default replica ID is `hostname + random UUID`, so a restarted pod is a new replica and starts its cursor at `latestSeq`, skipping events appended while it was down. If Redis was down during revocation, a stale L2 entry survives. Cursors are never deleted; the prune function is never called. | Use a stable replica ID or, on new-cursor init, bump the shared auth-cache epoch before marking caught up (and replay from 0). Prune stale cursors; wire `PruneAuthInvalidationEventsBefore` to a maintenance loop. Add a “cold replica + stale L2” test. |
| R-08 | **P1** | `internal/storage/postgres_batch_jobs.go:75-80`; `internal/storage/batch_jobs.go`; `migrations/0053` | The claim query contains the `UPDATE` clause twice → syntax error. `ClaimBatchJobs`, `RenewBatchJob`, `RetryBatchJob`, `CancelBatch`, `BatchConfig`, and migration 0053 have no production callers; `handleCancelBatch` still uses the old path. | Finish M23: fix SQL, build the leased worker pool, wire `StartWorkers`/`Shutdown`, stream output, enforce org/worker bounds, add live tests. If not ready, revert 0053 and keep #250 open — do not ship unused schema. |
| R-09 | **P2** | `internal/storage/postgres_audit_siem_outbox.go` | Delivered/dead-letter rows are never pruned; `EnqueueAuditSIEMEvent` lacks the `p.pool == nil → p.mem` fallback every sibling has. | Add retention for delivered/dead-letter rows; add the nil-pool fallback. |
| R-10 | **P2** | `internal/a2a/streams.go:161-165` | Subscribers drop any payload that is not `version==1`; during a rolling deploy, old replicas' legacy payloads are silently lost. | Accept the legacy shape for one release (or gate the strict check) and add a mixed-version test. |
| R-11 | **P2** | `internal/adapter/{openai,groq,ollama}/adapter.go` | Hard 502 if a legacy completion stream ends without `[DONE]`; some compatible providers close cleanly without it. | Add a provider/config capability (`require_stream_done`, default true) or tolerate clean EOF after at least one chunk; test both. |
| R-12 | **P2** | `internal/server/server.go:1886-1943`; `pkg/gateway/sdk.go:757-784` | `Shutdown`/`CloseContext` return `ctx.Err()` even when shutdown succeeded but the caller's context was already canceled. | Track completion separately; return nil on success. Add canceled-caller tests. |
| R-13 | **P3** | `internal/storage/postgres_quota_recovery_live_test.go` | `gofmt -l .` failure. | `gofmt -w` the file; keep `gofmt -l .` in the gate. |
| R-14 | **P3** | Plan, tasks, epic, `docs/UPGRADING.md`, `docs/CONFIGURATION_GUIDE.md` | Stale baseline/branch claims; contradictory Decisions 1/11; epic #236 unchecked; migration count/range wrong; new config keys undocumented. | Update all status docs in R0/R12; correct the migration count to 52 up files through 0053; check epic #236. |

---

## 4. Ordered remediation tasks

Do these before M24. Keep each task as its own commit on `fix/audit-remediation-remaining`, with `Refs #<issue>` and a matching focused test.

### R0 — Freeze and reconcile the workspace (no source changes)

1. Confirm no other writer is active. Preserve `fix/gateway-hardening` and its staged M16 files untouched; do not reset, clean, or merge it.
2. Work only in `/Users/qaadir/Desktop/dev/ai-gateway-go-audit-remediation` on `fix/audit-remediation-remaining`.
3. Rebase/merge `main` (`0acaf76`) if the branch is behind; do not force-push a shared branch.
4. Update the plan’s “Current state”, mark Decision 1 **superseded for M10–M34 by Decision 11**, record M23 as “partial/broken”, and correct the migration count/range.
5. Regenerate the tasks checklist from the plan (or mark it superseded), check epic #236, and note that M10–M22 are implemented-but-unreleased.
6. Verification: clean consolidation worktree; `git status` shows only the intended changes.

### R1 — Bound deployment-budget receipts

- Add a bounded receipt cache (LRU with TTL) or remove `localReceipts` when Redis already retains the receipt.
- Add `TestAuditDeploymentBudgetReceiptsBounded`: ingress > cap, assert `len(receipts) <= cap`.
- Run `go test -race -count=1 ./internal/router`.

### R2 — Reduce quota-recovery hot-path cost and add retention

- Decide the mode: **recommended** `quota_recovery_mode: multi_stage | all | off` (default `multi_stage`), so single-script descriptor admissions do not write Postgres.
- If the legacy/global path can be collapsed into one idempotent Lua script with slot-aligned keys, do that and remove the journal for that path.
- Add a maintenance prune for `quota_recovery_operations` (completed rows older than retention).
- Add a readiness/metric for “durable recovery enabled but Postgres unavailable”.
- Tests: single-script path does no journal write; multi-stage path does; prune removes only completed/old rows.

### R3 — Fix recovery lease and completion semantics

- `beginQuotaRecovery` sets `LeaseUntil = now + recoveryGrace` (configurable, default 30–60s).
- `ClaimQuotaRecoveryOperations` only selects `lease_until <= NOW()` (already) and re-leases atomically.
- `CompleteQuotaRecoveryOperation` is idempotent: a completed row returns nil.
- Test with a fake clock: start admission, run the sweeper before completion, assert no compensation and no false 503.

### R4 — Make compensation receipt-driven

- In each acquire Lua script, write a `(operation_id, stage)` receipt **after** all stage mutations.
- In each rollback script, skip unless the acquire receipt matches; keep the existing “already rolled back” receipt to prevent double compensation.
- Plan includes only stages the caller may attempt; recovery only compensates stages with an acquire receipt.
- Tests: plan exists but acquire never ran → counters unchanged; acquire applied then crash → compensated once; retry after compensation → no second decrement; global TPM belongs to other requests → not stolen.

### R5 — Make stream-accounting recovery durable and bounded

- Enqueue the recovered spend event first (stable event ID, idempotent), then mark the session `abandoned`; or insert both in one transaction.
- Set a conservative cost when possible; otherwise set `PricingStatusUnrecorded` and document the zero-cost contract.
- Add retention for `request_settled`/`abandoned` rows.
- Tests: crash after recovery claim but before spend enqueue → next sweep re-enqueues and settles; prune removes only terminal/old rows.

### R6 — Replace outbox lock/count with O(1) capacity

- Add a `spend_outbox_gauge` / `audit_siem_outbox_gauge` singleton row. Reserve capacity with one `UPDATE … WHERE pending < $limit RETURNING pending`; decrement on delivered/dead-letter; reconcile periodically against `COUNT(*)`.
- Keep the memory implementations under one lock with the same semantics.
- Add a multi-replica test (1000 concurrent inserts at cap 10) and a before/after benchmark of enqueue latency.
- Do not keep the global advisory lock + `COUNT(*)` per event.

### R7 — Fix auth invalidation recovery

- Prefer a stable replica ID (config/pod name); if not available, on new-cursor init bump the shared auth-cache epoch and start from a safe point.
- Delete cursors not updated within retention; call `PruneAuthInvalidationEventsBefore` from a bounded maintenance loop after cursor cleanup.
- Add tests: revoked key while Redis is down + replica restart with stale L2 → rejected; retention gap → L1 clear + epoch bump; prune respects active cursors.
- Document the retention/replay contract in `docs/UPGRADING.md`.

### R8 — Finish (or revert) M23 batches

Recommended: finish, because #250 is in scope and migration 0053 is already present.

1. Remove the duplicated `UPDATE` in `postgres_batch_jobs.go`.
2. Add a `BatchWorker` with `worker_count`, per-org concurrency, `FOR UPDATE SKIP LOCKED` claim, lease renewal, retry/cancel, and streaming output to storage.
3. Wire into `StartWorkers`/`Shutdown` with a bounded context.
4. Use `CancelBatch` in `handleCancelBatch` (terminal-state check).
5. Add live Postgres tests: SIGKILL recovery, lease expiry, second replica, shared files, cancel terminal job.
6. If the worker cannot be completed safely in this cycle: revert `0053` and `batch_jobs.go`/memory/postgres helpers, keep #250 open, and remove the unused `BatchConfig` or wire it in M24.

### R9 — Fix SIEM retention and nil-pool fallback

- Add delivered/dead-letter retention (prune method + maintenance call).
- Add `if p.pool == nil { return p.mem.EnqueueAuditSIEMEvent(...) }`.
- Test: delivered rows pruned; nil-pool path uses memory.

### R10 — A2A envelope compatibility

- Accept the legacy `{event_seq,event_type,state,payload}` shape for one release (or behind a compatibility flag), and count legacy messages.
- Do not start the publisher when Redis is nil; return a clear A2A-streaming-unavailable status instead of logging every 50 ms.
- Test: mixed v1/legacy publishers; no-Redis behavior.

### R11 — Adapter `[DONE]` compatibility

- Add `providers.require_stream_done` (default true) or a per-provider capability; allow clean EOF after at least one chunk when false.
- Test: clean EOF without `[DONE]` under both settings; truncated stream still fails.

### R12 — Shutdown semantics, gofmt, docs

- `Shutdown`/`CloseContext` return nil on completed shutdown, even if the caller's context was canceled; return errors only for interrupted/failed work.
- `gofmt -w internal/storage/postgres_quota_recovery_live_test.go`.
- Fix migration count/range in `docs/UPGRADING.md`; add migration `0053` and the new config keys (`batches.*`, stream timeouts, `storage.allow_unsafe_memory`) to the configuration guide.
- Check epic #236; mark M10–M22 “implemented, pending consolidated PR”; mark M23 partial.

### R13 — Verification and load gate

Run and attach evidence:

- `gofmt -l .` → empty.
- `go build ./...`, `go vet ./...`.
- `go test -race -count=1 ./internal/... ./pkg/... ./cmd/... ./tests/guardrails/...`.
- `make specgen` → no diff; `go mod tidy -diff` → clean.
- New R1–R12 tests, plus:
  - `TestAuditOutboxCapacityGauge` (multi-replica, cap).
  - `TestAuditQuotaRecoveryLeaseGrace`.
  - `TestAuditQuotaRecoveryNoBlindCompensation`.
  - `TestAuditStreamRecoveryEnqueueBeforeMark`.
  - `TestAuditAuthColdReplicaStaleL2`.
  - `TestAuditBatchLeaseRecovery` (live Postgres).
  - `TestAuditA2ALegacyEnvelope`.
  - `TestAuditShutdownSuccessWithCanceledContext`.
- Live: Postgres, Redis Cluster compose, response-dropping proxy, strict E2E, production Docker, Playwright.
- Performance: outbox enqueue p50/p95/p99 before/after; no global-lock convoy.

Then proceed with M24–M34 from the original plan, updating the plan’s progress log at each stop.

---

## 5. Milestone definition updates

Update the plan text as follows before implementation resumes:

- **M13:** add “stable replica identity or epoch-bump on new cursor”, “cursor cleanup”, and “wire the prune job” to Changes/Done-when. Remove the claim that pruning is already cursor-safe.
- **M16:** add “spend enqueue before abandonment mark (or same transaction)”, “terminal-session retention”, and the zero-cost policy for abandoned sessions.
- **M18:** add “initial lease = now + grace”, “acquire receipts per stage”, “compensate only receipted stages”, “journal only multi-stage admissions (configurable)”, and “prune completed operations”.
- **M19:** replace the advisory-lock + `COUNT(*)` design with the O(1) gauge reservation; add `localReceipts` bounding and a multi-replica capacity test.
- **M20:** add legacy envelope compatibility for one release and no-Redis publisher behavior.
- **M21:** add delivered/dead-letter retention and the nil-pool fallback.
- **M23:** mark as **partial/broken** until R8 passes; add the duplicate-`UPDATE` fix, worker wiring, and live tests.
- **M24:** explicitly include `batches.*` config only if R8 keeps the feature; otherwise remove it.
- **M27:** measure the outbox enqueue path after R6, not before.
- **M34:** correct the migration count/range and reconcile the plan/tasks/epic status; never claim a skipped live gate passed.

---

## 6. Merge and delivery

- Continue on `fix/audit-remediation-remaining`; do not use `fix/gateway-hardening` as the source of truth.
- Keep `fix/gateway-hardening` and its staged M16 files untouched (preserve, not merge). If its `7fcedad` follow-up contains a unique hardening change, port only that change deliberately after comparing it to the consolidation branch; do not merge the branch.
- Commit R1–R12 as milestone-organized commits, then M24–M34.
- Rebase onto `main` before opening the PR; run the full verification matrix on the final SHA.
- Delivery remains one consolidated PR for M10–M23 remediation + M24–M34, per Decision 11 and epic #229. If the user later chooses focused PRs, split by milestone and keep the same branch/commit order.
- Do not close epic #229 until M34 and the final verification matrix pass.

---

## 7. Open decisions (recommended defaults)

1. **Quota journaling mode:** `multi_stage` default (recommended), `all` only for operators who accept the Postgres hot-path cost, `off` only with an explicit degraded-accounting acknowledgement.
2. **M23:** finish the durable batch worker (recommended); if not feasible in this cycle, revert 0053 and keep #250 open.
3. **A2A envelope:** support legacy payloads for one release (recommended).
4. **Strict `[DONE]`:** keep strict by default, add `require_stream_done=false` for compatible providers (recommended).
5. **Delivery:** one consolidated PR (recommended; matches the epic and the existing branch).

---

## 8. Definition of done

The remediation is complete only when:

- R1–R13 pass, including their targeted tests and the live/load gates.
- The plan, tasks file, epic checkboxes, `docs/UPGRADING.md`, and the configuration guide agree with the code.
- No new table or in-memory cache grows without a documented retention/bound.
- The quota, spend, SIEM, auth-invalidation, stream-accounting, and batch paths have crash/restart/HA tests that fail on the pre-fix revision and pass on the fixed revision.
- `gofmt -l .`, `go vet ./...`, `make specgen`, `go mod tidy -diff`, the race suites, live Postgres, Redis Cluster, response-loss, Playwright, and production Docker gates all pass on the final SHA.
- Any gate that cannot be run is explicitly recorded as not run; it is never reported as passed.
