---
name: goroute-operator-ui
description: >-
  Develop, typecheck, build, budget-check, embed, and E2E-test GoRoute's React Operator Web UI (web/ -> internal/ui/dist/).
  Use when modifying frontend views, components, Tailwind styles, API clients in web/src/, or Playwright tests in tests/ui-e2e/.
  Do not use for pure Go backend tasks.
---
<!-- Generated from .agents/skills/goroute-operator-ui/SKILL.md by make specgen; DO NOT EDIT. -->
# GoRoute Embedded Operator Web UI Workflow

Follow [`.agents/rules/40-operator-web-ui.md`](../../rules/40-operator-web-ui.md) for CSP, bundle budgets, in-memory key safety, and Playwright isolation.

## Step 1: Sync OpenAPI Types & Develop in `web/src/`

1. If `docs/openapi/gateway.openapi.yaml` changed, regenerate TypeScript contract types first:
   ```bash
   cd web && npm run gen:types
   ```
2. Edit views, components, and API clients strictly under `web/src/` (never `internal/ui/dist/`).
3. Keep route views lazy-loaded (`React.lazy` + `Suspense`) and preserve strict CSP (`'self'` only) and WCAG AA contrast.
4. For interactive local development against a running gateway on `:8080`, run `make ui-dev`.

## Step 2: Typecheck, Lint, Unit Test, Build & Enforce Budgets

```bash
(cd web && npm run typecheck && npm run lint -- --quiet && npm test)
make ui-build
make ui-check-dist
```

Confirm ESLint 9 (`jsx-a11y`/`react-hooks`), TypeScript AST `formControls.test.ts`, and `deadClasses.test.ts` (`>=12px` floor, no `window.confirm()`, no dead Tailwind classes) pass, `web/scripts/check-budget.mjs` satisfies all size caps (`<= 700 KB` / `185 KB` gzip dist, `<= 35 KB` / `8 KB` CSS, `<= 150 KB` / `45 KB` per JS chunk), and `internal/ui/dist/` matches `web/dist/`.

## Step 3: Verify Go Embedding & Playwright E2E

Always run the Go embedding test:

```bash
go test -race -count=1 ./internal/ui/...
```

When Docker, Node.js, and Playwright Chromium are available, run the headless browser E2E suite (auto-provisions PostgreSQL 16 + Redis 8 and verifies strict CSP, console errors, and 10-view dark/light/responsive WCAG 2.1 AA compliance via `axe-core`; see `docs/nodes/operations/testing-tiers.md`):

```bash
make test-ui-e2e
```

Update `docs/nodes/protocols/operator-web-ui.md` if views or budgets change, then run `make specgen`.
