---
id: protocols-tool-orchestrator
title: Server-Side Autonomous Tool Loop Orchestrator
kind: architecture
hub: protocols-and-sdk
summary: Multi-turn LLM + MCP server-side tool execution loop with iteration caps, per-tool/cumulative deadlines, output truncation, anti-double-billing consolidation, and max_spend_micros enforcement.
code_paths:
  - internal/orchestrator/tool_loop.go
  - internal/server/handlers_inference.go
tests:
  - internal/orchestrator/tool_loop_test.go
  - internal/orchestrator/tool_loop_spend_cap_test.go
  - internal/orchestrator/tool_injection_test.go
depends_on:
  - platform-request-lifecycle
  - protocols-mcp-hub
  - finops-microdollar-accounting
related:
  - finops-rate-limits-and-quotas
  - operations-config-runtime-reference
  - security-guardrails
rules:
  - .agents/rules/00-core-invariants.md
  - .agents/rules/10-go-architecture.md
skills:
  - goroute-navigate
  - goroute-go-review
source_of_truth:
  - internal/orchestrator/tool_loop.go
---

# Server-Side Autonomous Tool Loop Orchestrator

`internal/orchestrator.ToolLoopOrchestrator` executes multi-turn model-and-tool loops server-side inside `/v1/chat/completions`, coordinating the inference router and `mcp.Hub` without forcing callers to round-trip intermediate tool invocations.

## Autonomous Execution Flow

```mermaid
sequenceDiagram
    actor Client
    participant Orch as ToolLoopOrchestrator
    participant Router as Inference Router
    participant Hub as MCP Hub
    participant FinOps as FinOps Ledger

    Client->>Orch: POST /v1/chat/completions (tools enabled)
    loop Up to MaxLoopRounds (within CumulativeTimeout & MaxSpendMicros)
        Orch->>Router: ExecuteChat(turn i)
        Router-->>Orch: tool_calls + usage(Pi, Ci)
        Orch->>Hub: CallTool(name, args) [PerToolTimeout + Guardrails]
        Hub-->>Orch: Tool result (truncated <= MaxToolOutputBytes)
        Orch->>Orch: Append assistant tool_calls + tool output
    end
    Orch->>FinOps: Record single consolidated SpendEvent (sum Pi, sum Ci)
    Orch-->>Client: Final synthesized Chat Completion
```

## Anti-Double-Billing FinOps Consolidation

Instead of debiting overlapping prompt history independently per turn, `ToolLoopOrchestrator` sums exact prompt and completion tokens across all `N` turns (`TotalPrompt = sum(Pi)`, `TotalCompletion = sum(Ci)`) and computes a single integer micro-dollar charge via `internal/finops` recorded as one consolidated `SpendEvent`.

## Execution Safety & Spend Boundaries

| Control | Config Key | Default | Behavior |
| --- | --- | --- | --- |
| **Iteration Cap** | `orchestrator.max_loop_rounds` | `5` | Stops infinite tool-calling loops cleanly. |
| **Cumulative Deadline** | `orchestrator.cumulative_timeout` | `60s` | Bounds total elapsed wall-clock time across all LLM and tool turns. |
| **Per-Tool Deadline** | `orchestrator.per_tool_timeout` | `10s` | Isolates slow upstream MCP tool executions. |
| **Tool Output Truncation** | `orchestrator.max_tool_output_bytes` | `512 KiB` | Truncates oversized tool payloads before appending to prompt history. |
| **Per-Loop Spend Cap** | `orchestrator.max_spend_micros` | `0` (unlimited) | Pre-checks cumulative spend across turns and MCP calls; aborts before dispatch with `429 orchestrator_spend_budget_exceeded` and fails closed with `503 orchestrator_pricing_unavailable` if the winning model lacks usable pricing. |

All tool arguments and tool outputs remain subject to caller 3-state MCP RBAC allowlists and `mcp.Hub` pre/post guardrail DLP (`tool_injection_test.go`).

## Neighbors

- **Depends on:** [Request Lifecycle](../platform/request-lifecycle.md), [MCP Hub](./mcp-hub.md), [Micro-Dollar Accounting](../finops/microdollar-accounting.md)
- **Related:** [Rate Limits & Quotas](../finops/rate-limits-and-quotas.md), [Runtime Config Reference](../operations/config-runtime-reference.md), [Guardrails](../security/guardrails.md)
