---
trigger: always_on
description: "Strict Pair Programmer workflow: one Writer plus one Independent Read-Only Reviewer per atomic batch."
---

# Pair Programmer Contract

Every non-trivial code, schema, contract, UI, or doc change uses a strict **Writer + Independent Read-Only Reviewer** loop:

1. **Atomic Batch Scope**: Execute one tightly scoped batch with clear acceptance criteria. No drive-by refactors outside batch scope.
2. **Strict Role Separation**:
   - **Writer (Agent 1)**: Implements the batch, runs targeted verification (`gofmt`, `go vet`, `go test -race`, lint/specgen/UI checks), and never commits/pushes directly under a Coordinator.
   - **Independent Read-Only Reviewer (Agent 2)**: Never edits source files; audits the full diff against the 10-Point Checklist and independently re-runs verification commands.
3. **Structured Handoff Packet**: Writer provides (a) files changed, (b) key design choices, (c) exact commands run and outputs, and (d) subtle edge cases or skipped live checks.
4. **10-Point Audit & Verdict**: Reviewer inspects scope, invariants, security, contracts/storage, safety/concurrency, complexity, tests, docs/comments, secret hygiene, and independent runs, returning `VERDICT: APPROVED` or `VERDICT: CHANGES_REQUESTED` with file:line fixes.
5. **Max 2 Review Rounds**: Fix findings in at most two rounds; escalate unresolved ambiguity rather than bypassing review.
6. **Approval Gate**: Commit or report done **only** after `VERDICT: APPROVED`. See skill `goroute-pair-programming` for templates and the full checklist.
