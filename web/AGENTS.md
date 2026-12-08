# Operator Web UI (`web/`)

React 18 SPA built into `internal/ui/dist/` (`go:embed`). Never edit `internal/ui/dist/` directly.

- **CSP & Charts:** `script-src 'self'`, `style-src 'self'`, zero `'unsafe-inline'`, zero inline `style=`, and no external CDNs. Build visualizations as inline SVGs under `src/ui/charts/` using `currentColor` and semantic CSS tokens.
- **Accessibility & UX:** Preserve WCAG 2.1 AA contrast (`>= 4.5:1`) in dark and light themes, `>=12px` typography (`src/a11y/deadClasses.test.ts`), single `<h1>` per view, `<ConfirmDialog />` (never `window.confirm()`), exact integer money parsing (`src/utils/money.ts`), and `id`/`name`/label + password-in-form hygiene (`src/a11y/formControls.test.ts`).
- **Budget (`check-budget.mjs`):** Dist `<= 700 KB` (`185 KB` gzip), CSS `<= 35 KB` (`8 KB` gzip), JS chunk `<= 150 KB` (`45 KB` gzip).
- **Mandatory checks:** `npm run gen:types` (if OpenAPI changed), `npm run typecheck`, `npm run lint -- --quiet`, `npm test`, `make ui-build && make ui-check-dist`.
- **Refs:** [`.agents/rules/40-operator-web-ui.md`](../.agents/rules/40-operator-web-ui.md) | [`goroute-operator-ui`](../.agents/skills/goroute-operator-ui/SKILL.md)
