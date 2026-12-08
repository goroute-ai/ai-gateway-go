---
id: routing-reasoning-and-sanitization
title: Reasoning Models, Parameter Sanitization & SSE Continuation
kind: reference
hub: routing-and-providers
summary: Canonical OpenAI reasoning model detection, capability-driven parameter stripping (X-Gateway-Dropped-Params), reasoning delta normalization, and mid-stream SSE continuation.
code_paths:
  - internal/domain/reasoning.go
  - internal/router/sanitization.go
  - internal/router/stream_continuation.go
  - internal/adapter/anthropic/adapter.go
  - internal/adapter/sse
  - internal/adapter/custom_headers.go
tests:
  - internal/domain/reasoning_test.go
  - internal/domain/reasoning_effort_test.go
  - internal/router/sanitization_test.go
  - internal/router/stream_continuation_test.go
  - internal/adapter/anthropic/adapter_extensions_test.go
  - internal/adapter/prefill_test.go
depends_on:
  - routing-providers-matrix
  - routing-filters-and-load-balancing
related:
  - routing-reliability-and-fallbacks
  - platform-request-lifecycle
  - protocols-http-api-overview
rules:
  - .agents/rules/10-go-architecture.md
skills:
  - goroute-go-review
  - goroute-navigate
source_of_truth:
  - internal/domain/reasoning.go
  - internal/router/sanitization.go
  - internal/router/stream_continuation.go
---

# Reasoning Models, Parameter Sanitization & SSE Continuation

Cross-provider routing requires adapting request parameters to each target deployment's declared wire capabilities and preserving reasoning outputs and mid-stream continuity without breaking OpenAI-compatible SDK clients.

## Canonical Reasoning Model Detection (`internal/domain/reasoning.go`)

`domain.IsOpenAIReasoningModel(model)` normalizes whitespace, case, and optional `provider/` prefixes (e.g., `openai/gpt-5-nano`) and matches:
- **Included families:** `o1*`, `o3*`, `o4*`, `gpt-5*`, `gpt-6*`.
- **Excluded non-reasoning variants:** Any model containing `-chat` (e.g., `gpt-5-chat-latest`).

## Request Sanitization & `X-Gateway-Dropped-Params` (`internal/router/sanitization.go`)

Before upstream dispatch, `sanitizeRequestForDeployment` clones `CanonicalChatRequest` (shallow clone + copy-on-write `ExtraParams`) and strips incompatible fields:
- **Precedence for `drop_unsupported_params`:** Request override (`goroute_extensions.drop_unsupported_params`) > `ModelGroup.DropUnsupportedParams` > router default (`router.drop_unsupported_params`).
- **OpenAI Reasoning Sampling Strip:** For any OpenAI reasoning model, `temperature` and `top_p` are **always** stripped on OpenAI deployments (and on other providers when `drop_unsupported_params` is enabled) so wire payloads never fail with unsupported sampling errors.
- **Provider & Capability Stripping (when enabled):**
  - Strips OpenAI-only extra params (`logprobs`, `top_logprobs`, `logit_bias`, `service_tier`, `store`, `prediction`, `audio`, `modalities`, `web_search_options`, `frequency_penalty`, `presence_penalty`, `seed`, `n`) when routing to non-OpenAI wire providers (`anthropic`, `gemini`).
  - Drops unsupported capability fields (`tools`, `response_format`, `reasoning_effort`, vision inputs) according to `GlobalModel.ResolveCapabilities()` tri-state flags.
- **Client Telemetry (`X-Gateway-Dropped-Params`):** Sorted, deduplicated dropped parameter names are delivered via `WithDroppedParamsObserver` so HTTP handlers emit `X-Gateway-Dropped-Params` before flushing response bytes (including before the first SSE chunk via `WithRouteMetaObserver`).

## Provider Reasoning Translation

- **OpenAI:** Translates `reasoning_effort` (`low`, `medium`, `high`) and reports reasoning token usage in `TokenUsage.ReasoningTokens`.
- **Anthropic:** Distinguishes Claude 3.7–4.5 fixed-budget thinking (`thinking: {"type":"enabled","budget_tokens":N}` with `max_tokens > 1024` validation) from Claude 4.6–5.5 adaptive thinking (`thinking: {"type":"adaptive","display":"summarized"}` + `output_config.effort`, parsing `output_tokens_details.thinking_tokens` into `TokenUsage.ReasoningTokens`). Native `/v1/messages` translates `thinking`/`output_config`/`tool_choice` canonically and emits `thinking` / `thinking_delta` blocks across sync and SSE streams. `normalizeAnthropicSampling` drops redundant `top_p` when both `temperature` and `top_p` are supplied (satisfying Claude 4.5+ strict sampling exclusivity while preserving `temperature`-only and `top_p`-only requests).
- **Gemini:** Translates `reasoning_effort` into model-aware `thinkingConfig` (`thinkingBudget` / `thinkingLevel`).
- **Groq & OpenRouter:** Preserves `reasoning_content` / `reasoning` fields across sync and streaming responses.

## Mid-Stream SSE Continuation (`internal/router/stream_continuation.go`)

When `router.enable_mid_stream_continuation` is `true` and an upstream SSE stream drops after emitting text chunks:
1. **Eligibility:** Plain-text stream only (no emitted tool-call deltas or non-text chunks), remaining continuation hops `< max_stream_continuations`, and an alternate deployment whose adapter implements `adapter.PrefillSupportChecker` (`SupportsAssistantPrefill() == true`).
2. **Prefill Resume:** Captures emitted text, reduces `max_tokens` (`original_max - estimated_emitted_tokens`), appends an assistant prefill message, and resumes generation on the alternate deployment while emitting `X-Gateway-Stream-Continued: true`.
3. **Graceful Failure:** If ineligible or exhausted, emits `event: error\ndata: {"error":{"message":"..."}}\n\n` followed by `data: [DONE]\n\n` so client SDKs handle termination cleanly.

## Neighbors

- **Depends on:** [Providers Matrix](./providers-matrix.md), [Filters & Load Balancing](./filters-and-load-balancing.md)
- **Related:** [Reliability & Fallbacks](./reliability-and-fallbacks.md), [Request Lifecycle](../platform/request-lifecycle.md), [HTTP API Overview](../protocols/http-api-overview.md)
