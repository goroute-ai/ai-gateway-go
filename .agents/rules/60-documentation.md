---
trigger: glob
globs: "docs/**, **/*.md, .agents/**, **/doc.go"
description: "Atomic Knowledge Graph node budgets, frontmatter contract, generic present-tense code comments, and Go godoc rules."
---

# Documentation & Knowledge Graph Rules

- **Atomic Knowledge Graph Format (`docs/nodes/<domain>/*.md`)**:
  - Every leaf node requires YAML frontmatter (`id`, `title`, `kind`, `hub`, `summary`, `code_paths`, `tests`, `depends_on`, `related`, `rules`, `skills`, `source_of_truth`) and a closing `## Neighbors` section linking its `depends_on` and `related` nodes.
  - `depends_on` edges must form an acyclic DAG; every leaf must belong to a hub linked from `docs/README.md` (`0` orphan nodes).
  - Every path in `code_paths`, `tests`, `rules`, `source_of_truth`, and every relative markdown link must resolve on disk.
- **Hard Size & Token Budgets (CI-Enforced by `make specgen`)**:
  - Leaf nodes (`docs/nodes/**/*.md`): `<= 6,144` bytes and `<= 160` lines (`~1,500` tokens max).
  - Domain hubs (`docs/hubs/*.md`): `<= 3,072` bytes and `<= 70` lines.
  - Rules (`.agents/rules/*.md`): `<= 3,072` bytes.
  - Skills (`.agents/skills/*/SKILL.md`): `<= 6,144` bytes with frontmatter `name` matching directory and clear `description`.
- **Generic, Present-Tense Code Comments & Docs**:
  - Write comments and docs describing *current* behavior, invariants, units (e.g., micro-dollars `µ$`, milliseconds), and *why*—never PR numbers, issue/audit/task IDs, batch labels, or historical migration chatter.
  - Avoid marketing buzzwords (`seamlessly`, `enterprise-grade`, `robust`) and unverified future claims; preserve obligation strength (`must`, `should`, `may`).
- **Go Godoc & Package Docs (`revive:exported`, `godot`, `misspell`, `dupword`)**:
  - Every exported symbol in `pkg/gateway/` and `internal/*` requires an intent-focused comment starting with the exact symbol name and ending with a period (`.`).
  - Every Go package must have a `doc.go` starting with `// Package <name> ...`.
  - Keep `pkg/gateway/` godoc free of `internal/` references and back key entrypoints with runnable `Example*` tests.
- **Regenerate After Doc Edits**: Always run `make specgen` after editing `docs/`, `.agents/`, or package layout so `docs/graph.json` and `docs/graph.md` stay deterministic and verified.
