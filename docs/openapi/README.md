# OpenAPI Specifications Documentation Hub

This directory serves as the centralized documentation repository for all **OpenAPI Specifications** used by `ai-gateway-go`.

The gateway is moving toward an **OpenAPI-first** workflow. The gateway contract and selected provider contracts exist, but runtime route registration and much gateway request decoding are still handwritten. Generated gateway types and interfaces are now reproducible; they are not yet the runtime source of truth for every route. Provider adapters translate between canonical domain requests and provider wire formats, and only some provider wire formats currently use generated DTOs.

---

## Specification Directory & Source Index

| Provider | Specification File | Format / Version | Upstream Origin / Fetch Command | Core Covered Endpoints |
| :--- | :--- | :---: | :--- | :--- |
| **Gateway Unified Contract** | [`gateway.openapi.yaml`](./gateway.openapi.yaml) | OpenAPI 3.1.0 | `internal/domain`, `internal/server`, and `internal/openapi` | `124` paths across `/v1` (`27`), `/admin/v1` (`84`), `/auth` (`9`), `/openai/v1` (`2`), and `/anthropic/v1` (`2`) |
| **OpenAI** | [`openai.openapi.yaml`](./openai.openapi.yaml) | OpenAPI 3.0.0 | Official OpenAI Repository (release `0c432eb`) | `POST /v1/chat/completions`, `POST /v1/embeddings`, `GET /v1/models` |
| **Anthropic Claude** | [`anthropic.openapi.yaml`](./anthropic.openapi.yaml) | OpenAPI 3.0.0 | Anthropic Messages REST API | `POST /v1/messages`, `POST /v1/messages/count_tokens`, `GET /v1/models` |
| **Groq** | [`groq.openapi.yaml`](./groq.openapi.yaml) | OpenAPI 3.0.3 | Groq OpenAI-Compatible Inference REST Spec | `POST /openai/v1/chat/completions`, `POST /openai/v1/completions`, `POST /openai/v1/audio/*`, `GET /openai/v1/models` |
| **OpenRouter** | [`openrouter.openapi.yaml`](./openrouter.openapi.yaml) | OpenAPI 3.0.3 | OpenRouter Unified Inference REST Spec | `POST /api/v1/chat/completions`, `GET /api/v1/models` |
| **Ollama** | [`ollama.openapi.yaml`](./ollama.openapi.yaml) | OpenAPI 3.0.3 | Ollama Local & Cloud Inference REST Spec | `POST /v1/chat/completions`, `POST /v1/completions`, `POST /v1/embeddings`, `GET /api/tags`, `GET /v1/models` |
| **Google Gemini** | [`gemini.openapi.yaml`](./gemini.openapi.yaml) | OpenAPI 3.0.3 | Official Google Discovery (`generativelanguage.googleapis.com/$discovery/OPENAPI3_0?version=v1beta`) | `POST /v1beta/models/{model}:generateContent`, `:streamGenerateContent?alt=sse`, `:embedContent`, `:batchEmbedContents`, `:countTokens`, `GET /v1beta/models` |
| **MCP Protocol** | [`mcp.openapi.yaml`](./mcp.openapi.yaml) | OpenAPI 3.1.0 | GoRoute MCP Virtual Hub & Scoped Server Contract (`2024-11-05`–`2026-07-28`) | `POST /mcp`, `/mcp/servers/{slug}`, `/mcp/toolsets/{slug}`, `GET/PUT /admin/v1/mcp/spec` |
| **A2A Protocol** | [`a2a.openapi.yaml`](./a2a.openapi.yaml) | OpenAPI 3.1.0 | Linux Foundation A2A v1.0 HTTP+JSON & SSE Contract | `GET /.well-known/agent-card.json` (`is_public` opt-in), `POST /a2a/v1/agents/{slug}`, `GET .../tasks/{taskID}:subscribe` |

---

## How the Gateway Uses These Specifications

```
                             ┌───────────────────────────────┐
                             │     Client Application        │
                             └──────────────┬────────────────┘
                                            │
                            (Standard OpenAI Wire Format)
                                            ▼
                             ┌───────────────────────────────┐
                             │  gateway.openapi.yaml (Hub)   │
                             │    CanonicalChatRequest       │
                             └──────────────┬────────────────┘
                                            │
      ┌──────────────┬──────────────┬───────┴──────┬───────────────┬───────────────┐
      ▼              ▼              ▼              ▼               ▼               ▼
┌────────────┐ ┌────────────┐ ┌────────────┐ ┌─────────────┐ ┌─────────────┐ ┌─────────────┐
│openai.yaml │ │anthropic   │ │ groq.yaml  │ │openrouter   │ │ ollama.yaml │ │ gemini.yaml │
│/v1/chat/*  │ │/v1/messages│ │/openai/v1/*│ │/api/v1/*    │ │/v1/*+/tags  │ │/v1beta/*    │
│(Bearer)    │ │(x-api-key) │ │(Bearer)    │ │(Bearer+Ref) │ │(Opt Bearer) │ │(x-goog-key) │
└────────────┘ └────────────┘ └────────────┘ └─────────────┘ └─────────────┘ └─────────────┘
```

1. **Reproducible Gateway Generation**: `gateway.gen.go` is generated from `gateway.openapi.yaml` with `oapi-codegen` v2.8.0 using [`gateway.codegen.yaml`](./gateway.codegen.yaml), alongside `oapi-codegen` provider DTOs generated from `groq.codegen.yaml`, `openrouter.codegen.yaml`, `ollama.codegen.yaml`, and `gemini.codegen.yaml` (with checked-in provider DTOs `openai_types.gen.go` and `anthropic_types.gen.go`). CI regenerates via `make specgen` and fails if committed output is stale.
2. **Contract Validation**: `oapi-codegen` validates the gateway and provider OpenAPI documents during generation. `cmd/specgen` semantically validates all checked-in OpenAPI documents (`gateway`, `openai`, `anthropic`, `groq`, `openrouter`, `ollama`, `gemini`), the MCP JSON Schema, and the generated A2A protobuf descriptor. Route parity is enforced across `/v1`, `/admin/v1`, `/auth`, `/openai/v1`, and `/anthropic/v1`.
3. **Runtime Mapping**: Provider adapters (`internal/adapter/{openai,anthropic,groq,openrouter,ollama,gemini}`) translate canonical requests/responses using the OpenAPI-generated DTOs in `internal/openapi/providers`.

---

## Updating Specifications

To refresh or update the upstream specifications:

### 1. Refresh OpenAI Specification
```bash
curl -s "https://raw.githubusercontent.com/openai/openai-openapi/0c432eb66fd0c758fd8b9bd69db41c1096e5f4db/openapi.yaml" -o docs/openapi/openai.openapi.yaml
```

### 2. Validate All Specifications
```bash
make specgen
```
