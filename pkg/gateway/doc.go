// Package gateway provides an embeddable, production-ready Go client and in-process
// router engine for the GoRoute AI Gateway.
//
// The package supports both in-process embedded routing (running within your Go service
// without an external HTTP daemon) and remote HTTP client modes communicating with a
// standalone GoRoute proxy container. Its entire exported API uses self-contained public
// Go types with zero internal package leaks, allowing external Go modules to import
// github.com/goroute-ai/ai-gateway-go/pkg/gateway cleanly.
//
// Key Features:
//   - Unified OpenAI-compatible interface across OpenAI, Anthropic, Google Gemini, Groq, OpenRouter, and Ollama, including consistent reasoning_effort ("none"-"max") and provider extra parameter forwarding (WithExtraParams, WithThinkingBudget).
//   - In-process or remote Chat completion and Server-Sent Events (SSE) token streaming (StreamChat, StreamChatWithMessages) with pre-stream routing telemetry, post-stream X-Gateway-Cost-Micros HTTP trailer settlement, streamed tool/reasoning/finish_reason aggregation, and mid-stream error propagation.
//   - Declarative model aliasing (e.g. "fast", "reasoning", "auto", "router/*", custom WithPreRouterAlias) with automated heuristic/custom pre-routing, resolved-target RBAC enforcement, and team-scoped exact/semantic caching.
//   - Least-privilege client scoping via Client.WithKey (clearing inherited admin keys), ephemeral default embedded MasterAdminKey generation, pure public CustomAuthenticator / CustomAuthorizer hooks, and native WithRedis / WithPostgres (with embedded SQL migrations) / WithLocalQuotaFallback options.
//   - Typed control-plane CRUD methods for organizations, teams, users, virtual keys, durable quota policies, Layer 0 org guardrails, end users, model groups, and deployments.
//   - Unified GuardrailScanner pipeline applying globally across tenants by default (with optional WithGuardrailOrgID scoping) across sync chat, SSE streaming, and structure-preserving JSON leaf redaction on MCP tool calls and results.
//   - Enterprise resilience: automatic retries, cross-provider fallbacks, and 3-state circuit breakers.
//   - Model Context Protocol (MCP 2024-11-05 through 2026-07-28 spec-generated releases) tool invocation, schema validation, and toolset execution.
//   - Linux Foundation Agent-to-Agent (A2A v1.0) task dispatch, timeline streaming, and emergency kill-switch controls via pure public A2A types (with optional WithA2A(bool) toggle and zero-warning no-Redis embedded startup).
//
// Concurrency, Lifecycle, Accounting & Allowlist Semantics:
//   - Client is safe for concurrent use by multiple goroutines. Callers starting an embedded
//     gateway via New (without WithRemote) must call Close or CloseContext to shut down the
//     embedded HTTP listener, background workers, and storage pools; Close is a no-op for remote
//     clients and borrowed copies created via WithKey or WithAdminKey.
//   - All monetary budget, spend, and cost fields use exact 64-bit integer micro-dollars
//     ($1.00 = 1,000,000 µ$).
//   - Tenant, team, virtual-key, and end-user allowlist slices use tri-state semantics:
//     nil inherits parent scope, whereas an empty non-nil slice ([]string{}) denies all.
//
// Basic In-Process Embedded Example:
//
//	package main
//
//	import (
//		"context"
//		"fmt"
//		"log"
//
//		"github.com/goroute-ai/ai-gateway-go/pkg/gateway"
//	)
//
//	func main() {
//		ctx := context.Background()
//
//		gw, err := gateway.New(
//			gateway.WithModelList(
//				gateway.ModelEntry{ModelName: "fast", Model: "openai/gpt-4o-mini", APIKey: "os.environ/OPENAI_API_KEY"},
//				gateway.ModelEntry{ModelName: "reasoning", Model: "anthropic/claude-sonnet-4-20250514", APIKey: "os.environ/ANTHROPIC_API_KEY"},
//			),
//		)
//		if err != nil {
//			log.Fatal(err)
//		}
//		defer gw.Close()
//
//		res, err := gw.Chat(ctx, "fast", "Explain Pure Go in one sentence.", gateway.WithReasoningEffort("none"))
//		if err != nil {
//			log.Fatal(err)
//		}
//		fmt.Printf("[%s] %s\n", res.Provider, res.Content)
//	}
//
// Remote HTTP Proxy Client Example:
//
//	client := gateway.NewClient("http://localhost:8080", "sk-gw-my-virtual-key")
//	res, err := client.Chat(ctx, "fast", "Hello via remote proxy!")
package gateway
