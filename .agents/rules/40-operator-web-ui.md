---
trigger: glob
globs: "web/**, internal/ui/**, tests/ui-e2e/**"
description: "Embedded React 18 Operator Web UI rules: go:embed dist parity, strict CSP, bundle budgets, in-memory auth, and Playwright isolation."
---

# Operator Web UI

- **Single-Binary `go:embed` Pipeline**:
  - Edit source strictly in `web/src/` (React 18 + Vite + TypeScript + Tailwind). Never edit compiled files in `internal/ui/dist/`.
  - Sync built assets via `make ui-build` and verify parity + budgets via `make ui-check-dist` and `go test -race -count=1 ./internal/ui/...`.
- **Strict Content Security Policy (CSP)**:
  - `/ui/` enforces `script-src 'self'` and `style-src 'self'` with **zero `'unsafe-inline'`** and zero external CDN fonts, scripts, or stylesheets.
  - Never add inline `<script>` tags or CSP-violating inline `style="..."` attributes.
- **Hard Bundle Size Budgets (`web/scripts/check-budget.mjs`)**:
  - Total dist: `<= 700 KB` uncompressed / `<= 185 KB` gzipped.
  - CSS: `<= 35 KB` uncompressed / `<= 8 KB` gzipped.
  - Single JS chunk: `<= 150 KB` uncompressed / `<= 45 KB` gzipped.
  - Keep route views lazy-loaded (`React.lazy` + `Suspense`) and avoid heavy runtime npm dependencies.
- **In-Memory Keys, OIDC & CSRF**:
  - Store admin/virtual keys strictly in React memory (`AuthContext`), clear TanStack Query caches on lock/logout, and keep `LoginView` OIDC-only + break-glass key unlock (zero password forms).
  - Echo `X-CSRF-Token` on all cookie-authenticated mutations.
- **Contract Types (`gen:types`)**: Whenever `docs/openapi/gateway.openapi.yaml` changes, regenerate `web/src/types/openapi.gen.ts` with `cd web && npm run gen:types` and verify `npm run typecheck && npm test`.
- **Playwright Isolation & Accessibility**:
  - Keep Playwright dependencies and specs strictly inside `tests/ui-e2e/`, never in `web/package.json`.
  - Preserve WCAG AA `axe-core` contrast compliance verified by `make test-ui-e2e` (prefer `transition-colors` over `transition` on buttons toggling `disabled:opacity-*`).
