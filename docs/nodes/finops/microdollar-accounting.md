---
id: finops-microdollar-accounting
title: Exact Integer Micro-Dollar Accounting & Pricing Provenance
kind: architecture
hub: finops-and-storage
summary: 64-bit integer micro-dollar pricing ($1 = 1,000,000 µ$) with pico-dollar intermediates, modality upper-bound estimators, and append-only pricing history.
code_paths:
  - internal/domain/usage.go
  - internal/finops/calculator.go
  - internal/finops/modality.go
  - internal/finops/budget_policy.go
  - internal/finops/a2a_reserve.go
  - internal/storage/postgres_routing.go
tests:
  - internal/domain/usage_test.go
  - internal/finops/finops_test.go
  - internal/finops/calculator_extensions_test.go
  - internal/finops/calculator_zero_test.go
  - internal/finops/modality_test.go
  - internal/storage/postgres_pricing_live_test.go
depends_on:
  - platform-system-topology
  - finops-postgres-schema
related:
  - finops-spend-outbox
  - finops-rate-limits-and-quotas
  - routing-providers-matrix
rules:
  - AGENTS.md
  - .agents/rules/30-contracts-and-storage.md
skills:
  - goroute-navigate
  - goroute-go-review
source_of_truth:
  - internal/finops/calculator.go
  - internal/finops/modality.go
---

# Exact Integer Micro-Dollar Accounting & Pricing Provenance

Every monetary rate, pre-dispatch budget reservation, settled request charge, and ledger total in GoRoute uses signed 64-bit integer **micro-dollars** (`int64`, `$1.00 USD = 1,000,000 µ$`). Floating-point arithmetic (`float64`) is forbidden across all financial math so multi-million-request aggregations never accumulate IEEE-754 drift.

## Pico-Dollar Intermediate Math (`internal/finops/calculator.go`)

`CalculateCostMicros` sanitizes provider token usage (`domain.SanitizeTokenUsage`), clamps cached prompt tokens to `<= prompt_tokens` and reasoning tokens to `<= completion_tokens`, preserves disjoint `CacheCreationTokens` (Anthropic `cache_creation_input_tokens`, bounded by `MaxSafeTokenCount` and included in `TotalTokens`), and accumulates saturated integer **pico-dollars** (`1e-12 USD = tokens * micros_per_1m`):

- **Input breakdown:** `nonCachedPrompt * InputCostMicrosPer1M` + `cachedPromptTokens * CachedInputCostMicrosPer1M` + `cacheCreationTokens * cacheWriteRate` (falling back to `InputCostMicrosPer1M` when `CacheWriteCostMicrosPer1M == 0`).
- **Output breakdown:** `regularCompletion * OutputCostMicrosPer1M` + `reasoningTokens * reasoningRate` (falling back to `OutputCostMicrosPer1M` when `ReasoningCostMicrosPer1M == 0`).
- **Ceiling division & overflow clamping:** Positive pico-dollar totals divide via `ceilDivPositive(numerator, 1_000_000)` so non-zero usage on paid models never rounds down to `0 µ$`, saturating cleanly at `domain.MaxSafeMicroDollars`.

## Modality Cost & Pre-Dispatch Upper Bounds (`modality.go`, `a2a_reserve.go`)

| Modality | Pre-Dispatch Upper Bound | Settled Calculation |
| --- | --- | --- |
| **Chat / Completions / Embeddings / Moderations** | `EstimateTokenCostUpperBound` (worst-case input/cache/output/reasoning rates) | `CalculateCostMicros` |
| **Images (`/v1/images/*`)** | Unit rate (`ImageCostMicrosBase` / `ImageCostMicrosHD` / `ModalityPricingJSON`) × `count` | `CalculateImageCostMicros` |
| **Audio STT (`/v1/audio/transcriptions`)** | `EstimateAudioSTTCostUpperBound` assuming `>= 4 kbps` (`500 bytes/sec`) floor | Duration seconds × `AudioSTTCostMicrosPerSecond` |
| **Audio TTS (`/v1/audio/speech`)** | Input character length × `AudioTTSCostMicrosPer1KChars` | Character count × `AudioTTSCostMicrosPer1KChars` |
| **A2A Agents** | `a2a_reserve.go` conservative reservation | Settled per downstream inference + agent execution |

### Attested Zero-Cost Admission (`IsAttestedZeroCost`) & Cache-Hit Parity

Budgeted callers fail closed if a model has `unknown` or `unrecorded` pricing status or an unattested `0` rate. Self-hosted or free-tier models (such as local Ollama deployments) are admitted budget-neutrally (`(0, true)`) only when `PricingStatus` is `verified` or `custom`, every priced dimension is `0`, and `PricingProvenanceSource` is non-empty.

Response cache hits (`cache_hit = true`, `cost_micros = 0`) are recorded in `spend_logs` for invocation telemetry but excluded from `UnpricedRequests`, `UnpricedTokens`, and `UnpricedByReason` in both `MemoryRepository` and `PostgresRepository` (`GetSpendSummary` and `GetTeamSpendSummary`, verified by `internal/storage/conformance_test.go`), preventing `$0` cache hits from triggering false unverified-pricing warnings.

## Append-Only Pricing Provenance (`model_pricing_history`)

Every pricing mutation on `global_models` appends an immutable versioned row to `model_pricing_history` guarded by `uq_model_pricing_history_model_version` (`(global_model_id, pricing_version)`), recording `pricing_status`, `pricing_provenance_source`, `pricing_provenance_url`, and effective timestamps. Each `spend_logs` record stamps `pricing_version` and `pricing_status` so historical cost audits remain reproducible across catalog refreshes.

## Neighbors

- **Depends on:** [System Topology](../platform/system-topology.md), [PostgreSQL Schema](./postgres-schema.md)
- **Related:** [Spend Outbox](./spend-outbox.md), [Rate Limits & Quotas](./rate-limits-and-quotas.md), [Providers Matrix](../routing/providers-matrix.md)
