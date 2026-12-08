---
trigger: glob
globs: "web/**, internal/ui/**, tests/ui-e2e/**"
description: "Embedded React 18 Operator Web UI rules: go:embed dist parity, strict CSP, WCAG 2.1 AA, bundle budgets, in-memory auth, and Playwright isolation."
---

# Operator Web UI

- **Single-Binary `go:embed` Pipeline**:
  - Edit source strictly in `web/src/` (React 18 + Vite + TypeScript + Tailwind). Never edit compiled files in `internal/ui/dist/`.
  - Sync built assets via `make ui-build` and verify parity + budgets via `make ui-check-dist` and `go test -race -count=1 ./internal/ui/...`.
- **Strict Content Security Policy (CSP) & Charts**:
  - `/ui/` enforces `script-src 'self'` and `style-src 'self'` with **zero `'unsafe-inline'`** and zero external CDN fonts, scripts, or stylesheets.
  - Never add inline `<script>` tags or CSP-violating inline `style="..."` attributes. Visualizations must use zero-dependency inline SVG components (`web/src/ui/charts/`) styled with `currentColor` and semantic CSS tokens.
- **Hard Bundle Size Budgets (`web/scripts/check-budget.mjs`)**:
  - Total dist: `<= 700 KB` uncompressed / `<= 185 KB` gzipped.
  - CSS: `<= 35 KB` uncompressed / `<= 8 KB` gzipped.
  - Single JS chunk: `<= 150 KB` uncompressed / `<= 45 KB` gzipped.
  - Keep route views lazy-loaded (`React.lazy` + `Suspense`) and avoid adding runtime npm dependencies.
- **In-Memory Keys, OIDC, Money & Safe Confirmations**:
  - Store admin/virtual keys strictly in React memory (`AuthContext`), clear TanStack Query caches on lock/logout, and keep `LoginView` OIDC-only + break-glass key unlock (zero password forms).
  - Echo `X-CSRF-Token` on all cookie-authenticated mutations.
  - Parse USD inputs into exact integer micro-dollars via `web/src/utils/money.ts` (never `parseFloat * 1_000_000`) and gate destructive actions with `<ConfirmDialog />` (never `window.confirm()`).
- **Contract Types (`gen:types`) & Static Lint**:
  - Whenever `docs/openapi/gateway.openapi.yaml` changes, regenerate `web/src/types/openapi.gen.ts` with `cd web && npm run gen:types`.
  - Pass `cd web && npm run typecheck && npm run lint -- --quiet && npm test` (ESLint 9 + `jsx-a11y` + `react-hooks`, TS AST `formControls.test.ts`, and `deadClasses.test.ts` enforcing `>=12px` text and banning dead classes/`window.confirm`).
- **Playwright Isolation & Accessibility**:
  - Keep Playwright dependencies and specs strictly inside `tests/ui-e2e/`, never in `web/package.json`.
  - Preserve 0 `moderate`/`serious`/`critical` WCAG 2.1 AA `axe-core` violations, single `<h1>`, `>=12px` visible text, and `<=1px` horizontal overflow across all 10 views (dark + light + `768px`/`390px`), verified by `make test-ui-e2e`.
