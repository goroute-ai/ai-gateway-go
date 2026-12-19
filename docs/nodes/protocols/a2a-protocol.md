---
id: protocols-a2a-protocol
title: A2A v1.0 Protocol, Signed Cards, gRPC, SSE & OpenAI Bridge
kind: architecture
hub: protocols-and-sdk
summary: Linux Foundation A2A v1.0 JCS/JWS signed agent cards (is_public fail-closed), native gRPC server, Subscribe-First SSE streaming, transactional outbox, and a2a/{slug} bridge.
code_paths:
  - internal/a2a/card.go
  - internal/a2a/router_service.go
  - internal/a2a/grpc_server.go
  - internal/a2a/stream_publisher.go
  - internal/a2a/stream_subscriber.go
  - internal/a2a/stream_proxy.go
  - internal/a2a/outbox_worker.go
  - internal/a2a/openai_bridge.go
  - internal/a2a/admission.go
  - internal/a2a/pb/a2a.pb.go
  - internal/a2a/pb/a2a_grpc.pb.go
tests:
  - internal/a2a/a2a_test.go
  - internal/a2a/grpc_server_test.go
  - internal/a2a/stream_proxy_test.go
  - internal/a2a/outbox_durability_test.go
  - internal/a2a/openai_bridge_test.go
  - internal/a2a/agent_isolation_and_push_security_test.go
  - internal/a2a/pb/codec_test.go
depends_on:
  - platform-request-lifecycle
  - finops-postgres-schema
  - finops-redis-keyspace
  - security-ssrf-and-redaction
related:
  - protocols-http-api-overview
  - protocols-go-sdk-embedded
  - security-allowlists-and-scim
  - security-upstream-auth
rules:
  - AGENTS.md
  - .agents/rules/20-security-and-auth.md
  - .agents/rules/30-contracts-and-storage.md
skills:
  - goroute-openapi-contract
  - goroute-go-review
source_of_truth:
  - internal/a2a/card.go
  - internal/a2a/router_service.go
  - internal/a2a/stream_subscriber.go
---

# A2A v1.0 Protocol, Signed Cards, gRPC, SSE & OpenAI Bridge

GoRoute implements the Linux Foundation Agent-to-Agent (A2A v1.0) specification across JSON-RPC/HTTP, native gRPC, real-time SSE streaming, and an OpenAI chat compatibility bridge backed by durable PostgreSQL task logs (`a2a_*` tables).

## Cryptographic Agent Cards & Fail-Closed Discovery (`card.go`, `jwks.go`)

1. **Upstream Verification:** Decodes upstream agent cards and validates JWS signatures (`ES256`, `RS256`, `EdDSA`) against trusted JWKS with a required `kid` header (`UpstreamCardVerifier`).
2. **Gateway Rewriting & RFC 8785 JCS Re-Signing:** Rewrites `supported_interfaces` to GoRoute gateway URLs, strips upstream signatures, canonicalizes via RFC 8785 JCS (`CanonicalizeJCS`), and signs with the gateway's Vault/KMS key.
3. **Fail-Closed `is_public` Boundary:** Unauthenticated discovery (`/.well-known/agent-card.json` and public agent card routes) serves only agents explicitly marked `is_public: true`; private agents remain strictly tenant-scoped and invisible across organizations.

## Subscribe-First SSE Streaming (`stream_publisher.go`, `stream_subscriber.go`, `stream_proxy.go`)

To guarantee zero missed events and zero duplicates across reconnects:
1. **Subscribe First:** Handler subscribes to Redis Pub/Sub (`gw:a2a:events:{taskID}`) before querying storage so live events buffer immediately.
2. **Durable Backfill:** Reads ordered historical rows from `a2a_task_events WHERE task_id = $1 AND event_seq > after_seq`.
3. **Deduplicated Drain:** Forwards buffered and live Pub/Sub events only when `event_seq > lastSentSeq`.

## Native gRPC Server, Transactional Outbox & OpenAI Bridge

- **Native gRPC (`grpc_server.go`, `internal/a2a/pb/`):** Exposes `lf.a2a.v1.A2AService` (`SendMessage`, `SubscribeToTask`) wired directly to `A2ARouter`, enforcing RBAC via gRPC metadata headers and strict `protojson.UnmarshalOptions{DiscardUnknown: false}` validation. Protobuf stubs are generated via `docs/specs/a2a/v1.0/generate.go`.
- **Transactional Outbox & Kill-Switch (`outbox_worker.go`):** Commits `a2a_task_events` and push webhook rows (`a2a_outbox_events`) in one PostgreSQL transaction; `OutboxWorker` (gated on `a2a.enabled`) claims rows via `FOR UPDATE SKIP LOCKED`, dispatches via `internal/security/network` with exponential backoff (`2^attempt * 100ms`), and quarantines exhausted rows to `dead_letter`. `StreamPublisher` is gated on `a2a.enabled` plus configured Redis (no-op in memory mode), and both workers expose nil-safe idempotent `sync.Once` `Stop()`. Emergency kill-switch (`POST /admin/v1/a2a/agents/{id}/kill-switch`) immediately blocks traffic with `HTTP 503 agent_killed`.
- **OpenAI Compatibility Bridge (`openai_bridge.go`):** Requests to `POST /v1/chat/completions` with `model: "a2a/{agent_slug}"` route into the A2A subsystem; when an agent enters `TASK_STATE_INPUT_REQUIRED`, the completion ID preserves `taskId` so follow-up turns resume the same durable task.

## Neighbors

- **Depends on:** [Request Lifecycle](../platform/request-lifecycle.md), [PostgreSQL Schema](../finops/postgres-schema.md), [Redis Keyspace](../finops/redis-keyspace.md), [SSRF & Redaction](../security/ssrf-and-redaction.md)
- **Related:** [HTTP API Overview](./http-api-overview.md), [Embedded Go SDK](./go-sdk-embedded.md), [Allowlists & SCIM](../security/allowlists-and-scim.md), [Upstream Auth](../security/upstream-auth.md)
