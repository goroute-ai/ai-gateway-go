---
name: goroute-openapi-contract
description: >-
  Update OpenAPI 3.1/3.0 contracts, add or modify HTTP endpoints or provider adapters, and regenerate Go DTOs and MCP protocol packages via make specgen.
  Use when changing /v1, /admin/v1, /auth routes, provider specs (openai, anthropic, groq, openrouter, ollama, gemini), or MCP YAML schemas.
  Do not use for database-only or UI-only edits; use goroute-add-provider when onboarding a brand-new upstream provider.
---
<!-- Generated from .agents/skills/goroute-openapi-contract/SKILL.md by make specgen; DO NOT EDIT. -->
# GoRoute OpenAPI & Protocol Contract Workflow

Follow [`.agents/rules/30-contracts-and-storage.md`](../../rules/30-contracts-and-storage.md) for all contract parity invariants.

## Step 1: Edit the Authoritative Specification First

1. **Gateway HTTP routes (`/v1`, `/admin/v1`, `/auth`, `/openai/v1`, `/anthropic/v1`):** Edit `docs/openapi/gateway.openapi.yaml`.
2. **Provider wire contracts:** Edit `docs/openapi/{openai,anthropic,groq,openrouter,ollama,gemini}.openapi.yaml` (plus matching `*.codegen.yaml`).
3. **MCP protocol schemas:** Update `docs/specs/mcp/<version>/schema.yaml` (`2024-11-05`..`2026-07-28`); keep `internal/mcp/spec/` synced via `cmd/mcpgen`.

## Step 2: Update Runtime Handlers & Route Registration

1. Implement or update the HTTP handler in `internal/server/handlers_*.go` with explicit domain conversions and RBAC/authz checks.
2. Register new `/v1` routes **inline** inside `r.Route("/v1", ...)` in `internal/server/server.go` so `cmd/specgen/routes.go` AST route parity discovers all routes.
3. For provider adapters, route outbound HTTP through `internal/security/network` and validate custom base URLs with `adapter.ValidateAndResolveBaseURL`.

## Step 3: Regenerate & Verify Contract Parity

```bash
make specgen
```

Verify:
- `cmd/mcpgen` regenerates all 5 MCP schema releases cleanly.
- `cmd/specgen` confirms `/v1`, `/admin/v1`, `/auth`, and provider alias parity plus OpenAPI/A2A/Knowledge Graph validation.
- If `docs/openapi/gateway.openapi.yaml` changed and affects UI types, run `cd web && npm run gen:types && npm run typecheck`.

## Step 4: Test & Sync Knowledge Graph

```bash
go test -race -count=1 ./cmd/specgen/... ./internal/server/... ./internal/adapter/... ./internal/mcp/...
```

Update `docs/nodes/protocols/http-api-overview.md` and `docs/openapi/README.md` if path counts or request/response schemas changed, then re-run `make specgen`.
