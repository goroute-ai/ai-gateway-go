---
name: goroute-pair-programming
description: >-
  Execute GoRoute's strict Pair Programmer workflow (1 Implementation Writer + 1 Independent Read-Only Reviewer) with structured Handoff Packets, the 10-Point Audit Checklist, and bounded fix rounds.
  Use when coordinating or executing any multi-file code, migration, contract, UI, or documentation batch.
  Do not use for single-line read-only lookups or exploratory questions.
---
<!-- Generated from .agents/skills/goroute-pair-programming/SKILL.md by make specgen; DO NOT EDIT. -->
# GoRoute Pair Programmer Workflow

Follow the pair-programming contract in [`AGENTS.md`](../../../AGENTS.md) and load [references/review-checklist.md](./references/review-checklist.md) for the full 10-Point Audit Checklist and message templates.

## Step 1: Define an Atomic Batch (Coordinator)

1. Scope one cohesive batch with explicit task IDs, files/packages in scope, and verification commands.
2. Assign **Agent 1 (Writer)** exclusive write ownership for the batch and **Agent 2 (Independent Read-Only Reviewer)** strict read-only audit ownership.

## Step 2: Implement & Verify (Agent 1 — Writer)

1. Read relevant rules under [`.agents/rules/`](../../rules/) and orient via `goroute-navigate` (`make nav`) before editing.
2. Implement **only** the assigned batch tasks; avoid drive-by refactors outside scope.
3. Run targeted checks (`gofmt -l`, `go vet`, `go test -race -count=1`, `make lint-tier-a` / `golangci-lint`, `make specgen`, `make ui-check-dist`, or `make security-pr` / `make security-scan` as applicable).
4. Do **not** run `git commit` or `git push`.
5. Deliver a structured **Writer Handoff Packet** (template in [references/review-checklist.md](./references/review-checklist.md)) containing files changed, key design choices, exact commands run + outputs, and edge cases or skipped live checks.

## Step 3: Independent Read-Only Audit (Agent 2 — Reviewer)

1. Never edit repository files.
2. Inspect `git status` and the full `git diff` independently against all **10 points** in [references/review-checklist.md](./references/review-checklist.md).
3. Independently re-execute the verification commands; do not rely solely on Writer-reported outputs.
4. Emit a structured **Reviewer Verdict**:
   - `VERDICT: APPROVED` — zero blocking defects.
   - `VERDICT: CHANGES_REQUESTED` — numbered list of blocking findings with exact `file:line` references and concrete fixes.

## Step 4: Bounded Fix Loop & Commit Gate (Coordinator)

1. If `CHANGES_REQUESTED`, return blocking findings to Agent 1 for a targeted fix pass, then re-invoke Agent 2 (maximum **2** review rounds before escalating ambiguity to the user).
2. Create a local Conventional Commit or report the batch complete **only** after `VERDICT: APPROVED`.
