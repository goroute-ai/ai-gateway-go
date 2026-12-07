---
id: security-guardrails
title: Guardrails Engine, External Drivers, Streaming & MCP DLP
kind: architecture
hub: security-and-identity
summary: Zero-dependency built-in PII/secret/injection/toxicity/regex engine, SSRF-enforced generic_http and openai_moderation drivers, SSE sliding-window redactor, MCP leaf DLP, and dry-run simulator.
code_paths:
  - internal/guardrails/engine.go
  - internal/guardrails/pipeline.go
  - internal/guardrails/resolver.go
  - internal/guardrails/sanitize.go
  - internal/guardrails/stream_filter.go
  - internal/guardrails/stream_session.go
  - internal/guardrails/mcp.go
  - internal/guardrails/toxicity.go
  - internal/guardrails/validation.go
  - internal/guardrails/admin_service.go
  - internal/guardrails/drivers/registry.go
  - internal/guardrails/drivers/generic_http.go
  - internal/guardrails/drivers/openai_moderation.go
  - internal/server/guardrails.go
  - internal/server/handlers_guardrails.go
tests:
  - internal/guardrails/guardrails_test.go
  - internal/guardrails/stream_filter_test.go
  - internal/guardrails/stream_filter_failclosed_test.go
  - internal/guardrails/mcp_leaf_redaction_test.go
  - internal/guardrails/action_precedence_test.go
  - internal/guardrails/drivers/generic_http_test.go
  - tests/guardrails/external_drivers_test.go
  - tests/e2e/guardrails_live_test.go
depends_on:
  - platform-request-lifecycle
  - security-ssrf-and-redaction
  - security-vault-and-kek-rotation
related:
  - protocols-mcp-hub
  - protocols-go-sdk-embedded
  - operations-telemetry-otlp
rules:
  - .agents/rules/00-core-invariants.md
  - .agents/rules/20-security-and-auth.md
skills:
  - goroute-navigate
  - goroute-go-review
source_of_truth:
  - internal/guardrails/engine.go
  - internal/guardrails/pipeline.go
  - internal/guardrails/stream_filter.go
---

# Guardrails Engine, External Drivers, Streaming & MCP DLP

GoRoute inspects inference prompts, model outputs, SSE streams, and MCP tool payloads through a deterministic built-in engine plus pluggable external and SDK guardrail drivers.

## Built-In Organization Policy Engine (`internal/guardrails/engine.go`)

Zero-external-dependency checks executed in-process:
- **Prompt Injection:** Normalized signature matching (`normalizeTextForSignatureCheck`).
- **PII & Secret Redaction:** Masks emails (`[REDACTED_EMAIL]`), SSNs (`[REDACTED_SSN]`), Luhn-verified payment cards (`[REDACTED_CARD]`), phone numbers (`[REDACTED_PHONE]`), IPv4 addresses (`[REDACTED_IP]`), and leaked API keys/PEM secrets (`[REDACTED_SECRET]`).
- **Toxicity Packs (`toxicity.go`):** 5-category built-in lexicon packs.
- **Blocked Keywords & Bounded Regexes (`validation.go`):** Enforces `<= 64` `blocked_patterns`, `<= 512` chars each, `<= 4,096` RE2 NFA instructions, and a `1,024`-entry bounded compiled LRU cache (bypassed during admin simulation via `WithUncachedPatternCompilation`).

## External Pipeline & Drivers (`pipeline.go`, `resolver.go`, `drivers/`)

- **Hook Precedence:** Resolves org-scoped `GuardrailDefinition` rows alongside global SDK definitions (`RegisterGlobalDefinition`, `OrgID: "*"` or `WithGuardrailOrgID`) in `precedence` order for `pre_call`, `post_call`, and `logging_only` (shadow audit) hooks.
- **Action Severity Precedence (`domain.PromoteGuardrailAction`):** Strictly monotonic **`block > redact > audit`** across all combined built-in, external, and SDK scanners.
- **2 Built-In External Drivers (SSRF-enforced via `internal/security/network`, Vault-decrypted secrets):**
  - `generic_http` (`generic_http.go`): Standard JSON webhook supporting `allow`/`block`/`flag`/`modify` and `NONE`/`BLOCKED`/`GUARDRAIL_INTERVENED`; ambiguous/unrecognized responses fail closed.
  - `openai_moderation` (`openai_moderation.go`): Text and image moderation.
  - Plus in-process Go SDK hooks via `gateway.WithGuardrailScanner`.
- Per-definition `timeout_ms` and `fail_open` (`false` default = fail-closed) govern external driver outages.

## Streaming SSE & MCP Guardrail Parity

- **Streaming (`stream_filter.go`, `stream_session.go`, `internal/server/guardrails.go`):** `StreamRedactor` (built-in) and `streamGuardrailSession` (external `post_call` drivers) apply a **`256 B` sliding window with `128 B` overlap** plus `flushStreamGuardrailBeforeFinish` so split PII, secrets, regexes, toxicity, or external violations are redacted or blocked before `finish_reason` emission.
- **MCP Tool DLP (`mcp.go`):** `mcp.Hub` runs `Pipeline.EvaluateMCPToolCall` (`pre_call`) and `Pipeline.EvaluateMCPToolResult` (`post_call`) using `json.Decoder.UseNumber()` scalar-leaf editing (`sanitize.go`) across strings and unquoted JSON numbers—preserving exact 64-bit integer precision across all MCP transports—while emitting `guardrail.triggered` audit logs and `X-Gateway-Guardrail-Action` / `X-Gateway-Output-Redacted` headers on single and batch JSON-RPC calls.

## Dry-Run Simulator (`admin_service.go`, `handlers_guardrails.go`)

`POST /admin/v1/organizations/{orgID}/guardrails/simulate` evaluates either the persisted org policy or an ephemeral draft `policy` (`EvaluateInputWithPolicy` / `EvaluateOutputWithPolicy`) against sample `prompt`/`text` and `direction` (`"input"` | `"output"`) without invoking upstream LLMs or persisting mutations.

## Neighbors

- **Depends on:** [Request Lifecycle](../platform/request-lifecycle.md), [SSRF & Redaction](./ssrf-and-redaction.md), [Vault & KEK Rotation](./vault-and-kek-rotation.md)
- **Related:** [MCP Hub](../protocols/mcp-hub.md), [Embedded Go SDK](../protocols/go-sdk-embedded.md), [Telemetry (OTLP/HTTP)](../operations/telemetry-otlp.md)
