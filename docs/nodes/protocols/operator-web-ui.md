---
id: protocols-operator-web-ui
title: Embedded Operator Web UI (React 18 + Vite + Tailwind)
kind: architecture
hub: protocols-and-sdk
summary: Single-binary go:embed React 18 SPA served at /ui/* with OpenAPI typegen parity, strict CSP, WCAG 2.1 AA dark/light themes, CSP-safe SVG charts, check-budget.mjs limits, and Playwright E2E.
code_paths:
  - internal/ui/ui.go
  - web/AGENTS.md
  - web/eslint.config.js
  - web/scripts/check-budget.mjs
  - web/src/App.tsx
  - web/src/utils/money.ts
  - web/src/ui/charts/BarList.tsx
  - web/src/views/agentic/A2ATab.tsx
  - web/src/views/agentic/MCPTab.tsx
tests:
  - internal/ui/ui_test.go
  - internal/ui/ui_bench_test.go
  - web/src/a11y/formControls.test.ts
  - web/src/a11y/deadClasses.test.ts
  - tests/ui-e2e/operator_ui.spec.mjs
depends_on:
  - protocols-http-api-overview
  - security-oidc-and-sessions
related:
  - platform-codebase-map
  - operations-testing-tiers
  - operations-telemetry-otlp
rules:
  - AGENTS.md
  - .agents/rules/40-operator-web-ui.md
skills:
  - goroute-operator-ui
  - goroute-openapi-contract
source_of_truth:
  - internal/ui/ui.go
  - web/scripts/check-budget.mjs
---

# Embedded Operator Web UI (React 18 + Vite + Tailwind)

GoRoute embeds its production React 18 + TypeScript + Vite + Tailwind CSS Operator Web UI directly into the single Go binary via `internal/ui/ui.go` (`//go:embed all:dist`), requiring zero Node.js runtime or host filesystem assets at deployment time.

## Static Serving & HTML5 History Fallback (`internal/ui/ui.go`)

1. `GET /ui` redirects `301 Moved Permanently` to `/ui/`.
2. Existing non-directory files under `dist/` (hashed JS/CSS chunks) serve with `Cache-Control: public, max-age=31536000, immutable`.
3. Existing directories (`/ui/assets/`) return `404 Not Found` (directory listing disabled).
4. Unknown SPA client routes (`/ui/playground`, `/ui/keys`, `/ui/cli`) fall back to `index.html` with `Cache-Control: no-cache` and `http.ServeContent` (`ETag` / `ModTime` preserved).

## Shell, Auth, Views & Developer Experience

- **Auth Modes:** OIDC SSO (`/auth/sso/{provider}/login`), CLI device approval (`/ui/cli`, `CLILoginView`), and emergency break-glass key (`GATEWAY_MASTER_ADMIN_KEY`, held strictly in JavaScript memory—never `localStorage` or `sessionStorage`). `LoginView` automatically defaults to the Break-Glass tab when no OIDC providers are configured. Cookie-authenticated mutations attach `X-CSRF-Token`, and `activeOrgId` persists in `sessionStorage` with reload validation and 401/lock cleanup.
- **Navigation, URL State & Resilience:** Single-source `NAV_META` organizes views into four groups (`Observe & Test`, `Traffic & Models`, `Access & Spend`, `Security & System`), renders an off-canvas drawer below `1024px` (Escape, focus trap, resize auto-close), synchronizes filter/tab state via zero-dependency `useUrlParam`, and isolates view crashes with `<ErrorBoundary />`.
- **Route-Split Views (`React.lazy` + `Suspense`):** `OverviewView` (dismissible 4-step `<QuickstartCard />`, live telemetry + latency/cache/health visualizations), `PlaygroundView` (SSE/JSON chat, alias readiness indicators, complete 4-language code export, request/trace FinOps deep-links, omits unmodified default `top_p >= 1.0`), `OrganizationsView`, `ModelsView` (log-scale context/pricing bars, priority-tier weight split), `KeysView` (250ms debounced search, 5-language reveal quickstart snippets, `CopyChip`, `ProgressMeter`), `FinOpsView` (`24h`/`7d`/`30d`/`All time` range, clickable breakdown cross-filters incl. `Spend by User`, spend pagination, Audit cursor stack + `QuotasTab`), `GuardrailsView` (evaluation `PipelineDiagram`, de-cumulated latency `Histogram`, dry-run simulator), `CredentialsView`, `AgenticView` (`MCPTab`, `A2ATab`), and `ConfigView` (searchable 22-section explorer with sticky TOC, collapsible cards, mini-tables, and Copy JSON).
- **Exact Money & Safe Modals:** Financial fields parse USD strings into exact integer micro-dollars via `web/src/utils/money.ts` (never `parseFloat * 1e6`). Destructive actions use `<ConfirmDialog />` (zero native `window.confirm()`).

## Strict CSP, Visualizations, Accessibility & Budgets

- **Strict CSP & Zero-Dep Charts:** Enforces `script-src 'self'` and `style-src 'self'` with zero `'unsafe-inline'` and zero inline `style=` attributes. Inline SVG charts (`web/src/ui/charts/{RangeBar,SegmentedBar,BarList,Histogram,PipelineDiagram}.tsx`) load in a dedicated `charts` chunk using `currentColor` and semantic CSS tokens.
- **Accessibility & Static Gates:** Dark and light themes meet WCAG 2.1 AA contrast (`>= 4.5:1`) with global `:focus-visible` rings, `prefers-reduced-motion` support, `<TabList />`, single `<h1>` per view, and a `>=12px` text floor. Enforced continuously by ESLint 9 (`typescript-eslint`, `react-hooks`, `jsx-a11y`), TypeScript AST `formControls.test.ts`, `deadClasses.test.ts`, and 10-view dark/light/responsive `axe-core` checks in `make test-ui-e2e`.
- **OpenAPI Sync & Hard Budgets (`web/scripts/check-budget.mjs`):** `npm run gen:types` syncs `web/src/types/openapi.gen.ts` from `docs/openapi/gateway.openapi.yaml`; `make ui-build && make ui-check-dist` enforces total dist `<= 700 KB` (`<= 185 KB` gz), single JS chunk `<= 150 KB` (`<= 45 KB` gz), and CSS `<= 35 KB` (`<= 8 KB` gz).

## Neighbors

- **Depends on:** [HTTP API Overview](./http-api-overview.md), [OIDC & Sessions](../security/oidc-and-sessions.md)
- **Related:** [Codebase Map](../platform/codebase-map.md), [Testing Tiers](../operations/testing-tiers.md), [Telemetry (OTLP/HTTP)](../operations/telemetry-otlp.md)
