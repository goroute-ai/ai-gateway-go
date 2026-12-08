# Operator Web UI (`web/`)

React 18 SPA built into `internal/ui/dist/` (`go:embed`). Never edit `internal/ui/dist/` directly.

- **CSP & A11y:** `script-src 'self'`, `style-src 'self'`, zero `'unsafe-inline'`, no external CDNs; preserve WCAG AA contrast, declare `id`, `name`, and `<label htmlFor>`/`aria-label` on every form control, and enclose every password input inside a `<form>` with an accessible hidden `autoComplete="username"` field (enforced by `src/a11y/formControls.test.ts` and `tests/ui-e2e/operator_ui.spec.mjs`).
- **Budget (`check-budget.mjs`):** Dist `<= 700 KB` (`185 KB` gzip), CSS `<= 35 KB` (`8 KB` gzip), JS chunk `<= 150 KB` (`45 KB` gzip).
- **Mandatory checks:** `npm run gen:types` (if OpenAPI changed), `tsc --noEmit` (`npm run typecheck`), `npm test`, `make ui-build && make ui-check-dist`.
- **Refs:** [`.agents/rules/40-operator-web-ui.md`](../.agents/rules/40-operator-web-ui.md) | [`goroute-operator-ui`](../.agents/skills/goroute-operator-ui/SKILL.md)
