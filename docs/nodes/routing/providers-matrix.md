---
id: routing-providers-matrix
title: First-Class Provider Adapters, Modality Matrix & Model Catalog
kind: reference
hub: routing-and-providers
summary: 6 OpenAPI-first upstream LLM adapters (OpenAI, Anthropic, Gemini, Groq, OpenRouter, Ollama), supported modalities, embedded 235-model catalog, and 4-layer discovery worker.
code_paths:
  - internal/adapter
  - internal/adapter/openai
  - internal/adapter/anthropic
  - internal/adapter/gemini
  - internal/adapter/groq
  - internal/adapter/openrouter
  - internal/adapter/ollama
  - internal/modelcatalog
  - internal/modelmgmt
  - internal/domain/provider_normalize.go
tests:
  - internal/adapter/adapter_test.go
  - internal/modelcatalog/catalog_test.go
  - internal/modelmgmt/modelmgmt_test.go
  - tests/e2e/gemini_provider_test.go
  - tests/e2e/ollama_provider_test.go
depends_on:
  - platform-system-topology
  - security-ssrf-and-redaction
  - security-upstream-auth
related:
  - routing-reasoning-and-sanitization
  - routing-reliability-and-fallbacks
  - finops-microdollar-accounting
rules:
  - .agents/rules/00-core-invariants.md
  - .agents/rules/30-contracts-and-storage.md
skills:
  - goroute-add-provider
  - goroute-openapi-contract
source_of_truth:
  - internal/adapter/adapter.go
  - internal/modelcatalog/catalog.go
---

# First-Class Provider Adapters, Modality Matrix & Model Catalog

GoRoute integrates upstream LLM vendors through zero-SDK, OpenAPI-first Go adapters (`internal/adapter/<provider>/`) backed by generated wire DTOs in `internal/openapi/providers/` (`make specgen`). Every outbound call routes through `internal/security/network`.

## Provider Modality Matrix

| Provider (`domain.ProviderType`) | Wire Contract | Auth Header | Chat & SSE | Embeddings | Completions | Audio (STT/TTS) | Images / Moderation | Discovery (`ListModels`) |
| --- | --- | --- | :-: | :-: | :-: | :-: | :-: | --- |
| `openai` | `openai.openapi.yaml` | `Authorization: Bearer` | Yes (+ Responses, Realtime, Files, Batches) | Yes | Yes (+ Stream) | Yes / Yes | Yes / Yes | `GET /v1/models` |
| `anthropic` | `anthropic.openapi.yaml` | `x-api-key` + `anthropic-version` | Yes (+ Messages, `count_tokens`, thinking, prompt cache) | No | No | No | No | `GET /v1/models` |
| `gemini` | `gemini.openapi.yaml` | `x-goog-api-key` | Yes (native `v1beta :generateContent` / `:streamGenerateContent?alt=sse`, `thinkingConfig`) | Yes (`:embedContent` / `:batchEmbedContents`) | No | No | No | `GET /v1beta/models` |
| `groq` | `groq.openapi.yaml` | `Authorization: Bearer` | Yes (preserves `reasoning` / `reasoning_content`) | No | Yes (+ Stream) | Yes / Yes | No | `GET /v1/models` |
| `openrouter` | `openrouter.openapi.yaml` | `Authorization: Bearer` + attribution headers | Yes (preserves reasoning deltas) | No | No | No | No | `GET /api/v1/models` |
| `ollama` | `ollama.openapi.yaml` | Optional `Bearer` | Yes (root or `/v1` base URL normalization, strips `keep_alive`) | Yes | Yes (+ Stream) | No | No | Native `/api/tags` + `/v1/models` fallback |

## Adapter Contracts (`internal/adapter/adapter.go`)

- **Core Contract (`ProviderAdapter`):** `Provider()`, `ChatCompletion`, `StreamChatCompletion`, `Embeddings`, `ListModels`.
- **Optional Capability Interfaces:** `ModerationAdapter`, `ImageAdapter`, `AudioAdapter`, `CompletionAdapter`, `StreamingCompletionAdapter`, `OperationSupportChecker`, `PrefillSupportChecker`, and `IdempotencySupportChecker`.
- **Preflight Credential Validation (`POST /admin/v1/credentials/validate`):** Creates a transient in-memory `ProviderCredential` and calls `adp.ListModels` over `internal/security/network` before persistence, returning `success`, `unsupported_by_provider` (`404`/`501`), or `failed` (`401`/`403`) with latency telemetry.
- **Provider Aliases:** Canonicalized by `domain.NormalizeProvider` (`internal/domain/provider_normalize.go`) and registered in `internal/server/server.go` (`adapter.Registry`).

## Embedded Model Catalog & 4-Layer Discovery

- **Embedded Catalog (`internal/modelcatalog/`):** Unpacks `catalog.json.gz` merged with curated `verified_overrides.json` (235 callable model/provider records, validated by `go run ./cmd/catalog-sync -check`) via `sync.Once` into lock-free lookup maps (`modelsByID`, `modelsByPN`, `modelsByName`, ~66 ns/op zero-alloc). `IsCallableProvider` separates callable routes from metadata-only rows.
- **4-Layer Model Management (`internal/modelmgmt/`):** Combines (1) global catalog, (2) org provider subscriptions, (3) org model availability policies, and (4) model groups/deployments. `DiscoveryWorker` (`discovery_worker.go`) runs Redis leader-locked 6-hour polling to sync newly discovered upstream models without overwriting curated pricing overrides.

## Neighbors

- **Depends on:** [System Topology](../platform/system-topology.md), [SSRF & Redaction](../security/ssrf-and-redaction.md), [Upstream Auth](../security/upstream-auth.md)
- **Related:** [Reasoning & Sanitization](./reasoning-and-sanitization.md), [Reliability & Fallbacks](./reliability-and-fallbacks.md), [Micro-Dollar Accounting](../finops/microdollar-accounting.md)
