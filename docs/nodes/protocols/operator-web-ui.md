---
id: protocols-operator-web-ui
title: Embedded Operator Web UI (React 18 + Vite + Tailwind)
kind: architecture
hub: protocols-and-sdk
summary: Single-binary go:embed React 18 SPA served at /ui/* with OpenAPI typegen parity, strict CSP, check-budget.mjs size limits, OIDC/CSRF auth, and streaming chat playground.
code_paths:
  - internal/ui/ui.go
  - web/AGENTS.md
  - web/scripts/check-budget.mjs
  - web/src/App.tsx
  - web/src/views/agentic/A2ATab.tsx
  - web/src/views/agentic/MCPTab.tsx
tests:
  - internal/ui/ui_test.go
  - internal/ui/ui_bench_test.go
  - web/src/a11y/formControls.test.ts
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
2. Existing non-directory files under `dist/` (such as hashed JS/CSS chunks) serve with `Cache-Control: public, max-age=31536000, immutable`.
3. Existing directories (such as `/ui/assets/`) return `404 Not Found` (directory listing disabled).
4. Unknown SPA client routes (`/ui/playground`, `/ui/keys`, `/ui/cli`) fall back to `index.html` with `Cache-Control: no-cache` and `http.ServeContent` (`ETag` / `ModTime` preserved).

## Views, Authentication & Security Controls

- **Auth Modes:** OIDC SSO (`/auth/sso/{provider}/login`), CLI device approval (`/ui/cli`, `CLILoginView`), and emergency break-glass key (`GATEWAY_MASTER_ADMIN_KEY`, held strictly in JavaScript memory—never `localStorage` or `sessionStorage`). Cookie-authenticated mutations attach `X-CSRF-Token`.
- **Route-Split Views (`React.lazy` + `Suspense`):** `LoginView`, `CLILoginView`, `OverviewView` (backed by `GET /admin/v1/observability/metrics`), `PlaygroundView` (streaming SSE chat + guardrail/routing headers; omits unmodified default `top_p >= 1.0` so strict providers like Anthropic Claude 4.5+ accept default payloads cleanly), `OrganizationsView`, `ModelsView`, `KeysView` (`TempBudgetModal`), `FinOpsView` (`QuotasTab`), `GuardrailsView` (interactive dry-run simulator), `CredentialsView` (preflight validation), `AgenticView` (`MCPTab`, `A2ATab`), and `ConfigView`.
- **Strict CSP & Accessibility:** Enforces zero `'unsafe-inline'` scripts/styles, WCAG AA color contrast verified in headless Chromium via `axe-core` (`make test-ui-e2e`), and full-app form-control hygiene (every `<input>`, `<select>`, and `<textarea>` declares `id`, `name`, and `<label htmlFor>`/`aria-label`, and every password input lives in a `<form>` with an accessible hidden `autoComplete="username"` companion), guarded continuously by `web/src/a11y/formControls.test.ts` (Vitest) and `tests/ui-e2e/operator_ui.spec.mjs` (Playwright).

## Contract Parity & Bundle Budgets (`web/scripts/check-budget.mjs`)

- **OpenAPI Type Sync:** `npm run gen:types` regenerates TypeScript API types directly from `docs/openapi/gateway.openapi.yaml`; `make ui-build && make ui-check-dist` rebuilds and verifies `internal/ui/dist/` parity.
- **Enforced Production Budgets:**
  - Total `dist/` bundle: `<= 700 KB` uncompressed / `<= 185 KB` gzipped.
  - Single JS chunk: `<= 150 KB` uncompressed / `<= 45 KB` gzipped.
  - CSS bundle: `<= 35 KB` uncompressed / `<= 8 KB` gzipped.

## Neighbors

- **Depends on:** [HTTP API Overview](./http-api-overview.md), [OIDC & Sessions](../security/oidc-and-sessions.md)
- **Related:** [Codebase Map](../platform/codebase-map.md), [Testing Tiers](../operations/testing-tiers.md), [Telemetry (OTLP/HTTP)](../operations/telemetry-otlp.md)
