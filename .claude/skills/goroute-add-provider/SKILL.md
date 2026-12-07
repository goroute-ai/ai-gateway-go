---
name: goroute-add-provider
description: >-
  Add a new first-class upstream LLM provider to GoRoute AI Gateway following its OpenAPI-first adapter architecture.
  Use when integrating a new model vendor (OpenAI-compatible or custom wire protocol), generating provider DTOs, registering provider enums/adapters, or wiring a provider across router, catalog, SDK, and Operator Web UI.
  Do not use for modifying existing /v1 or /admin/v1 gateway routes only (use goroute-openapi-contract instead).
---
<!-- Generated from .agents/skills/goroute-add-provider/SKILL.md by make specgen; DO NOT EDIT. -->
# Adding a New Upstream Provider

Follow [`.agents/rules/10-go-architecture.md`](../../rules/10-go-architecture.md) and [`.agents/rules/30-contracts-and-storage.md`](../../rules/30-contracts-and-storage.md), and walk through [references/provider-touchpoints.md](./references/provider-touchpoints.md) for the full file checklist.

## Step 1: Author OpenAPI Contract & Generate Wire DTOs

1. Create `docs/openapi/<provider>.openapi.yaml` (OpenAPI 3.0/3.1) for supported endpoints (chat/messages, streaming chunks, models list, optional embeddings/audio/images). Prefix every `components.schemas` name with the PascalCase provider name (shared `package providers`).
2. Create `docs/openapi/<provider>.codegen.yaml` pinned to `oapi-codegen` v2.8.0 (`package: providers`, `models: true`, `output: providers/<provider>_types.gen.go`).
3. Add the `//go:generate` directive in `internal/openapi/generate.go` **before** `cmd/specgen`, register the spec in `cmd/specgen/main.go`, and update provider descriptions in `docs/openapi/gateway.openapi.yaml`.
4. Run `make specgen` to generate `internal/openapi/providers/<provider>_types.gen.go` and verify parity.

## Step 2: Register Domain Enum & Config Normalization

1. Add `Provider<Name> ProviderType = "<provider>"` and append to `AllProviders()` in `internal/domain/inference.go`.
2. Map canonical names/aliases in `domain.NormalizeProvider` (`internal/domain/provider_normalize.go`) and, only if unambiguous, bare-model prefixes in `config.ParseProviderModel` (`internal/config/config.go`).

## Step 3: Implement `internal/adapter/<provider>/`

Reference `openrouter` (minimal OpenAI), `groq` (multi-modality), `ollama` (optional-auth local/cloud), or `anthropic` (custom wire + SSE).
1. Create `doc.go` and `adapter.go` storing `*http.Client` (default `adapter.NewPooledHTTPClient(120 * time.Second)`) and `*network.Policy` (`SetSSRFPolicy`).
2. Implement `adapter.ProviderAdapter` (`Provider`, `ChatCompletion`, `StreamChatCompletion` using `adapter.StreamingContext(ctx)` + `sse.ReadEvents`, `Embeddings`, `ListModels`) and applicable capability interfaces (`OperationSupportChecker`, `PrefillSupportChecker`, modality adapters).
3. Enforce adapter requirements: `adapter.ResolveCredentialBaseURL`, `observability.InjectTraceHeaders`, `defer resp.Body.Close()` + `adapter.ReadBoundedBody`, `domain.ClassifyUpstreamStatus`, reserved-field guards on `req.ExtraParams`, and `adapter.ValidateAndSanitizeMediaURL` / `FetchRemoteDataURIWithPolicy` for remote media.

## Step 4: Wire Server, Router, FinOps, Catalog, SDK & UI

1. Register in `buildAdapterRegistry` (`internal/server/server.go`) with `SetSSRFPolicy(netPolicy)` and add `<PROVIDER>_API_KEY` handling in `internal/bootstrap/`.
2. Update `isOpenAIWireProvider` (`internal/router/sanitization.go`) for non-OpenAI wire formats, `ResolveTokenizerProfile` (`internal/ratelimit/tokenizer.go`), and fallback micro-dollar pricing (`internal/modelmgmt/repository.go`).
3. Add baseline `domain.GlobalModel` seeds in `internal/storage/memory.go` (and a new paired `0002+` migration in `migrations/` if seeding Postgres). Refresh `internal/modelcatalog/catalog.json.gz` via `make catalog-sync` and verify `go run ./cmd/catalog-sync -check`.
4. Update `configs/config.example.yaml`, optional SDK mock handlers (`pkg/gateway/`), and Operator Web UI (`web/src/types/index.ts`, `CredentialsView.tsx`, `ModelsView.tsx`, `CatalogueTab.tsx`, `Badge.tsx`).

## Step 5: Test & Update Knowledge Graph

1. Add `internal/adapter/<provider>/adapter_test.go` (sync, SSE, tools, `ListModels`, error classification, `traceparent`, SSRF rejection) and extend `internal/adapter/adapter_test.go`, `prefill_test.go`, and `internal/config/config_test.go`.
2. Run verification:
   ```bash
   make specgen && gofmt -l . && go vet ./...
   go test -race -count=1 ./cmd/specgen/... ./internal/domain/... ./internal/config/... ./internal/adapter/... ./internal/router/... ./internal/server/... ./internal/modelmgmt/... ./internal/storage/... ./pkg/gateway/...
   ```
   If UI changed, also run `(cd web && npm run typecheck && npm test) && make ui-build && make ui-check-dist && go test -race -count=1 ./internal/ui/...`.
3. Update `docs/openapi/README.md`, `docs/nodes/routing/providers-matrix.md`, `docs/nodes/platform/codebase-map.md`, and `docs/nodes/operations/config-runtime-reference.md`, then re-run `make specgen`.
