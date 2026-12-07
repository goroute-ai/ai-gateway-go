# GoRoute AI Gateway — Claude Code Instructions

@AGENTS.md

## Where Rules, Skills & Docs Live

- **Invariants:** in `AGENTS.md` (imported above).
- **Path-scoped rules:** `.claude/rules/` — generated from `.agents/rules/` by `make specgen`; do not edit.
- **Procedural skills:** `.claude/skills/` — generated from `.agents/skills/` by `make specgen`; do not edit.
- **Codebase Knowledge Graph:** [`docs/README.md`](./docs/README.md); `docs/graph.json` is machine-only.
- Keep machine-local overrides in `.claude/settings.local.json` or `CLAUDE.local.md` (gitignored). Do not add local files under `.claude/rules/` or `.claude/skills/`; `make specgen` replaces them.
