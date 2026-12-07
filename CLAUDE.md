# GoRoute AI Gateway — Claude Code Instructions

@AGENTS.md

## Where Rules, Skills & Docs Live

- **Invariants & Rules (SSOT):** [`.agents/rules/`](./.agents/rules/) (`00-core-invariants.md`, `01-pair-programming.md`, plus domain glob rules).
- **Procedural Runbooks (Skills):** [`.agents/skills/`](./.agents/skills/).
- **Codebase Knowledge Graph:** [`docs/README.md`](./docs/README.md) (`docs/graph.json` for instant low-token lookup).
- Keep machine-local overrides in `.agents/local/` (gitignored). Do not duplicate rules in `.claude/rules/`.
