# GoRoute AI Gateway — Upgrade & Rollback Guide

This guide covers safe zero-downtime upgrades, the consolidated PostgreSQL schema baseline (`migrations/0001_initial_schema.{up,down}.sql`, consolidating historical migrations `0001`–`0058` into a single reversible pair), and rollback precautions for GoRoute AI Gateway **`v0.4.0`+**.

> [!IMPORTANT]
> Always back up your PostgreSQL database before running schema migrations, and upgrade gateway replicas in lockstep with schema migrations.

---

## Consolidated Schema Baseline Cutover (`0001_initial_schema`)

Historical migrations `0001_init_schema` through `0058_outbox_capacity_gauge_shards` (`113` SQL files) have been consolidated into a single 100% schema- and seed-equivalent reversible baseline pair:

- `migrations/0001_initial_schema.up.sql`
- `migrations/0001_initial_schema.down.sql`

### Legacy Pre-Consolidation Fail-Fast Guard

Before applying `0001_initial_schema.up.sql`, the PostgreSQL migration runner (`RunMigrationsDir`, `RunMigrationsFS`, `RunMigrations`, and `gateway migrate --dry-run`) inspects `schema_migrations`:

- **Fresh databases** (empty `schema_migrations`): apply `0001_initial_schema.up.sql` automatically and record its SHA-256 checksum.
- **Already-consolidated databases** (`0001_initial_schema.up.sql` present): verify checksum and apply any subsequent `0002+` migrations normally.
- **Legacy pre-consolidation databases** (`0001_init_schema.up.sql` or any pre-consolidation filename present without `0001_initial_schema.up.sql`): fail fast with `storage.ErrLegacyPreConsolidationSchema` so an unverified existing database is never mutated accidentally.

### Cutting Over an Existing Pre-Consolidation Database

1. **Ensure you are at the final pre-consolidation schema (`0058_outbox_capacity_gauge_shards.up.sql`)** using your previous GoRoute binary before upgrading.
2. **Back up PostgreSQL** (`pg_dump` or snapshot).
3. **Compute the SHA-256 checksum** of `migrations/0001_initial_schema.up.sql`:
   ```bash
   sha256sum migrations/0001_initial_schema.up.sql
   ```
4. **Transition `schema_migrations` atomically** inside a single transaction once the schema is verified at `0058`:
   ```sql
   BEGIN;
   DELETE FROM schema_migrations WHERE filename <> '0001_initial_schema.up.sql';
   INSERT INTO schema_migrations (filename, checksum)
   VALUES ('0001_initial_schema.up.sql', '<sha256-of-0001_initial_schema.up.sql>')
   ON CONFLICT (filename) DO UPDATE SET checksum = EXCLUDED.checksum;
   COMMIT;
   ```
5. **Verify with dry-run** before rolling replicas:
   ```bash
   ai-gateway migrate --dry-run -config /path/to/config.yaml
   ```

---

## Historical Release Upgrade Notes (v0.3.4 → v0.4.0)

1. **Prompt Injection Guardrail Action (`block` or `audit` Only)**:
   - `prompt_injection_action: "redact"` has been removed from the OpenAPI contract and Admin API validation (`POST /admin/v1/organizations/{orgID}/guardrails` returns `400 invalid_guardrail_action`).
   - Any pre-existing persisted guardrail policy still storing `prompt_injection_action = 'redact'` now **fails closed immediately when loaded** (`400 unsupported_prompt_injection_action`) with explicit upgrade guidance rather than waiting for an injection match or emitting misleading redaction metadata. Update affected policies to `"block"` or `"audit"`.
2. **Fail-Closed Static MCP Server Authentication**:
   - Registering or updating an MCP server with `auth_type: "static"` now requires either a non-empty `auth_secret` (for Bearer credentials) or a non-reserved authentication header (such as `X-Auth-Token` or `X-Access-Token`) in `static_headers`.
   - At runtime, any existing `auth_type: "static"` MCP server without a decrypted secret or static authentication header fails closed instead of sending unauthenticated requests upstream. Switch unauthenticated servers explicitly to `auth_type: "none"`.
3. **Durable Transactional Auth Invalidation Log (Migration `0049`)**:
   - Migration `0049_auth_invalidation_events.up.sql` adds `auth_invalidation_events` and per-replica `auth_invalidation_cursors`. Virtual key, organization, team, project, user, team membership, and operator session mutations now append invalidation events in the same PostgreSQL transaction.
   - Replicas prefer stable identities (`GATEWAY_REPLICA_ID` / `POD_NAME`), heartbeat their replay cursor while active, bump the shared `gw:auth:cache_epoch` whenever a brand-new replica cursor initializes against a non-empty log or encounters a retention gap, and periodically prune stale inactive cursors before cursor-safe event pruning. Replicas bypass L1/L2 auth caches whenever disconnected or catching up. L2 auth cache keys use `gw:auth:key:v3:<cache_epoch>:<key_hash>` with single-key Redis Cluster–safe commands.
4. **Durable Stream Accounting Sessions & Separated Stream Timeouts (Migration `0050`)**:
   - Migration `0050_stream_accounting_sessions.up.sql` adds `stream_accounting_sessions` to persist `request_started` before streaming content and transition sessions to `request_settled` or recoverable `abandoned` on process crash/disconnect.
   - Abandonment recovery claims stale sessions via `FOR UPDATE SKIP LOCKED`, enqueues the deterministic idempotent recovery `SpendEvent` (marking `pricing_status = "unrecorded"` when cost cannot be computed) **before** marking the session `abandoned`, and periodically prunes aged terminal rows.
   - Streaming HTTP/SSE and TTS requests separate first-token/idle timeouts (`providers.stream_first_token_timeout`, `providers.stream_idle_timeout`) from optional total stream caps (`providers.stream_total_timeout`), refresh inbound HTTP write deadlines on progress so healthy long-running streams are not truncated by `server.write_timeout`, and support `providers.require_stream_done` (`GATEWAY_PROVIDERS_REQUIRE_STREAM_DONE`) to enforce strict `[DONE]` termination on legacy completion streams.

5. **Production storage settings**:
   - Use lowercase `storage.mode: postgres` with a PostgreSQL DSN and verified TLS. The production Compose example expects `POSTGRES_TLS_CERT_FILE`, `POSTGRES_TLS_KEY_FILE`, and `POSTGRES_SSLROOTCERT`. The Kubernetes example expects a `postgres-tls` secret with the server certificate, private key, and CA. For a temporary compatibility window, set `storage.allow_insecure_postgres_tls: true` explicitly.
   - Non-development memory deployments require explicit `storage.allow_unsafe_memory_in_production: true`.

6. **Durable quota recovery (migration `0052`)**
   - Apply migration `0052_quota_reservation_recovery` before starting the new binaries. It stores pending admission compensation plans so interrupted operations can be recovered after restart.
   - Budget admissions and spend updates consult the most recently committed reset to select the Redis spend epoch. Older counters age out independently. Complete the gateway rollout before relying on epoch isolation across replicas.

7. **Durable leased batch workers (migration `0056`)**
   - Migration `0056_batch_job_leases.up.sql` is strictly additive: it adds `lease_owner`, `lease_until`, `attempt_count`, `checkpoint_line`, and `last_error` to `batches` plus a partial claim index. No backfill or downtime is required, and the down migration drops exactly those additions.
   - `batch.durable_workers` defaults to `true`. Each replica runs a bounded worker pool (`batch.worker_count`, default `4`) that claims expired or validating batches with `FOR UPDATE SKIP LOCKED`, renews leases every third of `batch.lease_duration`, and enforces `batch.max_concurrent_per_org`. Restarting or SIGKILLing a replica no longer abandons `in_progress` batches: another replica reclaims them after the lease expires.
   - Batch JSONL output is now streamed to a per-attempt temporary file and atomically renamed, bounded by `batch.max_output_bytes` (default `128 MiB`) instead of a `512 MiB` in-memory buffer. A worker panic is isolated and marks only that batch `failed`; the gateway and other workers stay alive.
   - Multi-replica deployments using PostgreSQL must mount shared `ReadWriteMany` storage at `server.file_storage_dir` (Helm `filesStorage.enabled: true`) or provide an object-store backend before enabling batches. Startup rejects local-only ephemeral storage in non-development environments unless `batch.allow_local_storage_multi_replica: true` is set for a single-replica emergency override.
   - For a one-release single-replica rollback, set `batch.durable_workers: false`. Do not use that mode in HA; it is scheduled for removal in the next minor release.

8. **Durable leased SIEM audit outbox (migration `0055`)**
   - Migration `0055_audit_siem_outbox.up.sql` adds a durable, leased `audit_siem_outbox` table. Local `audit_logs` remain the authoritative retention record; external SIEM delivery is an independent asynchronous copy.
   - When `audit.siem_webhook.enabled` is true, accepted audit events are inserted into the outbox in the same transaction as `audit_logs` (or atomically under the memory repository mutex). Events survive channel overflow, retries, process restart, and shutdown until delivered or explicitly dead-lettered.
   - A full durable outbox (`audit.siem_webhook.max_queue_size`) surfaces an audit persistence error and preserves the local audit row instead of silently dropping the external copy. Delivery retries use capped exponential backoff with jitter, stable `X-Gateway-Idempotency-Key` headers, and a dead-letter state after eight failed attempts.
   - Operators must alert on `gateway.audit.siem.outbox.dead_letter > 0` (`gateway_audit_siem_outbox_dead_letter` in Prometheus OTLP translation) and sustained `gateway.audit.siem.outbox.pending` (`gateway_audit_siem_outbox_pending`) growth. Delivered rows are pruned after the retention window.

9. **Guardrail Policy Bounds, Ambiguous External Decisions & IPv6/NAT64 Egress**
   - `blocked_keywords` policies are now capped at `64` keywords, `256` bytes per keyword, and `8192` cumulative bytes, and reject empty or ASCII control-character entries. Admin updates (`POST /admin/v1/organizations/{orgID}/guardrails`) and the dry-run simulator (`/guardrails/simulate`) enforce these limits. Legacy persisted policies still load: keywords are lowercased and deduplicated at compile time, and the streaming holdback window is clamped to `2048` bytes so no policy can force unbounded stream buffers.
   - External `generic_http` guardrails that return HTTP `200` with an empty body, `{}`, an unknown schema, or a bare `{"texts":[...]}` no longer silently allow the request. Responses must carry an explicit `decision`/`action`, `allowed`/`flagged`/`blocked` boolean, or a non-empty `violations` array (which blocks). Ambiguous responses fail closed unless the guardrail sets `fail_open: true`; legacy empty-body allow webhooks must explicitly opt in with `allow_empty_200_allow: true` in the driver config.
   - `openai_moderation` now rejects responses whose `results` length does not match the submitted text/image input count, failing closed unless `fail_open: true`.
   - Egress SSRF validation now blocks deprecated IPv4-compatible, IPv4-translated, RFC 6052/8215 NAT64, 6to4, Teredo, and RFC 6666 discard IPv6 prefixes by default, and extracts embedded IPv4 addresses so cloud metadata destinations (`169.254.169.254`, `169.254.170.2`, `100.100.100.200`, `fd00:ec2::254`) remain non-bypassable even when `allow_private_networks` or `allowed_private_cidrs` is configured. Operators using custom NAT64 prefixes can list them in `security.network.outbound_ssrf.nat64_prefixes` (or `GATEWAY_SECURITY_SSRF_NAT64_PREFIXES`).
   - `network.Policy.ValidateURL` continues to reject any URL containing embedded userinfo (`ErrURLUserinfoBlocked`).

10. **Release Gates & Helm/Kubernetes Pod Security**
    - `release.yml` is the single release and container-publishing entry point: it runs the reusable `ci.yml` verification workflow once against the exact tag ref before packaging release assets (`publish-release`) and calling the reusable `docker-publish.yml` workflow for multi-arch image publishing and Cosign keyless signing (both publishing jobs are protected by the `release` GitHub Environment). Manual `workflow_dispatch` runs default to `publish: false` (dry-run) and require `tag`; set `publish: true` only when you intend to create external artifacts.
    - `make release-check` now depends on the strict, non-skippable `test-e2e-strict` target. Use `make release-gate-test` for the read-only release workflow/Helm security checks.
    - The Helm chart and `deployments/k8s/gateway-deployment.yaml` now set `automountServiceAccountToken: false` and `seccompProfile.type: RuntimeDefault`. The chart's `NetworkPolicy` egress is destination-scoped for DNS, PostgreSQL, Redis, HTTPS, and optional OIDC; HTTPS excludes `169.254.169.254/32` and private ranges by default.
    - Operators using in-cluster private endpoints must populate `networkPolicy.egress.{postgres,redis,https,oidc}.to` (for example `podSelector`, `namespaceSelector`, or `ipBlock`). See [Deployment Guide](./DEPLOYMENT.md#networkpolicy-egress) for examples.
    - The Helm migration Job now runs `gateway migrate` instead of the legacy `-migrate-only` flag; custom images can still override `migration.command`.

11. **Fail-Closed Installer & Digest-Pinned Images**
    - `install.sh` no longer falls back to a hardcoded `v0.3.4` tag when the GitHub latest-release API fails, is rate-limited, or returns an unexpected tag. It exits non-zero and asks for an explicit version (`VERSION=v0.4.0 sh install.sh` or `sh install.sh v0.4.0`), which is also the supported path for air-gapped or API-quota-limited installs.
    - Installation now requires `sha256sum` (coreutils) or `shasum` (Perl) plus a downloadable `checksums.txt`. The archive's SHA-256 must match the exact release filename entry before extraction; a missing tool, missing checksums, substring-only match, or digest mismatch aborts the install.
    - Release `checksums.txt` is now included in the `actions/attest-build-provenance` subject set. Set `VERIFY_ATTESTATION=1` to also run `gh attestation verify` during installation (requires the GitHub CLI).
    - `deployments/Dockerfile` base images are pinned to multi-arch OCI index digests (`golang:1.26-alpine@sha256:...` and `gcr.io/distroless/static-debian12:nonroot@sha256:...`), and the builder sets `GOTOOLCHAIN=local`/`CGO_ENABLED=0` so builds never fetch a live Go toolchain. Bump digests only through a reviewed dependency-update PR that resolves the new index digest with `docker buildx imagetools inspect <image>:<tag>`.
    - The new root `.dockerignore` keeps VCS metadata, `.env*` files, keys, `.tmp`/`.kilo`/`.agents`, `node_modules`, and top-level `bin/`/`dist/` out of the Docker build context while explicitly retaining `internal/ui/dist/` for `//go:embed`.

12. **Enforced Agentic Tool-Loop Spend Caps**
    - `orchestrator.max_spend_micros` (`GATEWAY_ORCHESTRATOR_MAX_SPEND_MICROS`, default `0` = unlimited) is now enforced by the server-side MCP tool loop. When positive, the gateway accounts every LLM turn and every resolved MCP tool call in integer micro-dollars, aborts before dispatching a tool that would exceed the cap, and returns `429 orchestrator_spend_budget_exceeded`. Enabling the cap requires verified or custom pricing for the winning model; otherwise the loop fails closed with `503 orchestrator_pricing_unavailable` rather than charging zero. No migration is required.

13. **Pricing Uniqueness, Ledger Retention & Bounded Summaries**
    - Migration `0057_pricing_uniqueness_and_ledger_indexes.up.sql` deduplicates any historical `(global_model_id, pricing_version)` rows deterministically, then adds `uq_model_pricing_history_model_version`, plus retention/range indexes on `spend_logs` and `audit_logs`. The down migration drops exactly those objects. No table rewrite or downtime is required beyond the one-time deduplication scan.
    - `UpdateModelPricing` and `UpdateCatalogueModel` now lock the `global_models` row (`SELECT ... FOR UPDATE`) before incrementing `pricing_version`, so concurrent writers serialize instead of losing updates or creating duplicate history versions.
    - Spend and audit retention are configurable: `finops.spend_log_retention_days` (default `90`), `audit.retention_days` (default `365`), and `finops.max_summary_window_days` (default `90`). Set a retention value to `0` to disable pruning for compliance environments that require indefinite retention. Pruning runs in bounded batches (at most `5000` rows per source per tick) under a PostgreSQL advisory lock, so replicas do not contend or generate unbounded WAL.
    - `GET /admin/v1/spend/summary` now accepts optional RFC 3339 `start` and `end` query parameters. When omitted, it summarizes the last `30` days; ranges are clamped to `finops.max_summary_window_days`. This bounds previously unbounded all-time scans.
    - Very large clusters that need cheaper mass deletion can replace batched pruning with declarative monthly range partitioning on `spend_logs(created_at)` and `audit_logs(created_at)` as an optional maintenance-window migration. The bundled batched pruner remains the default.

14. **Bounded Rolling-24h Buckets, Post-Spend Cache Publication & Tool-Safe Semantic Cache**
    - Rolling-24h budget admission now sums at most 288 five-minute Redis Hash fields (`gw:dq:{org:<id>}:roll24h:v2:<scope>:buckets`) instead of scanning every spend event in the trailing window. Cold hydration from PostgreSQL uses `GROUP BY` on the same five-minute bucket, so at most 288 integer pairs are transferred. Legacy `gw:dq:{org:<id>}:r24h:<scope>` ZSET keys are no longer read and expire naturally; no migration or manual cleanup is required.
    - The rolling window is now evaluated at five-minute bucket granularity. Spend ages out when its entire bucket leaves the 288-field window, so the effective retention can extend up to five minutes past the exact 24-hour boundary.
    - Active priority-caller admission now counts per-priority-class ZSETs (`gw:cap:{org:<id>}:prio:active:<model>:<class>`) with `ZREMRANGEBYSCORE`/`ZCARD` instead of scanning every active caller; distinct class names are capped and overflow folds into `default`. Healthy Redis registrations no longer take the local fallback lock.
    - Response cache publication on `/v1/chat/completions`, `/v1/embeddings`, `/v1/completions`, `/v1/responses`, and `/v1/messages` now occurs strictly after durable spend persistence succeeds. A `503` spend-persistence failure never leaves an unbilled response cached. Concurrent identical cold misses for the same principal are coalesced by singleflight; followers settle as `$0` cache hits.
    - Semantic cache lookup and storage are disabled for tool-bearing requests and tool-call responses. Exact-match chat cache keys and semantic scope hashes now bind `ProjectID`, `UserID`, and `VirtualKeyID` in addition to `OrgID`/`TeamID`, so principals on the same team cannot cross-hit each other's entries. Expect a one-time cold warmup for chat cache entries after upgrading; no Redis index rebuild is required.

15. **Production Security Hardening (Fail-Closed Defaults, Vault AAD, Encrypted MCP Headers & Manifest Parity)**:
    - **No Hardcoded Default Secrets or Postgres DSN**: `config.Default()` no longer embeds default `master_admin_key`, `master_encryption_key`, or `postgres_dsn` values; retired publicly known default keys are rejected across **all** environments (`development`, `test`, `staging`, `production`), and weak/placeholder values are rejected for `master_admin_key`, `master_encryption_key`, and `session_secret` in non-development environments. Direct binary launches must supply explicit secrets via config or environment variables.
    - **Strict Vault AAD by Default**: `security.vault.allow_legacy_aad_fallback` now defaults to `false` (strict AAD-only decryption). Deployments upgrading from pre-AAD databases must explicitly set `security.vault.allow_legacy_aad_fallback: true` during their KEK rotation window and revert it to `false` once rotation completes.
    - **MCP `static_headers` Encrypted at Rest**: Values stored in `mcp_servers.static_headers` are now encrypted at rest using Vault AES-256-GCM envelopes bound to per-organization, per-server, per-header AAD, with transparent legacy plaintext read fallback and automatic re-wrapping/upgrade during `POST /admin/v1/security/rotate-kek`.
    - **Dedicated Cache Redis TLS Enforcement**: Non-development environments now require `rediss://` or `cache.redis_tls: true` for dedicated `cache.redis_addr`/`redis_addrs` (mirroring `storage.redis_*`), with optional `cache.redis_tls_ca_file`/`cert_file`/`key_file`/`server_name` custom CA/mTLS settings and temporary opt-out `cache.allow_insecure_redis_tls: true` (`GATEWAY_CACHE_ALLOW_INSECURE_REDIS_TLS`).
    - **Discovery Auto-Approve Default**: `discovery.auto_approve` now defaults to `false` in both `config.Default()` and `configs/config.yaml`.
    - **File API & Error Redaction**: `storage_path` is removed from `/v1/files` JSON responses and the OpenAPI `FileObject` schema; pre-logger startup config errors and HTTP 500 storage/vault errors are scrubbed.
    - **Global Host Allowlist & Embedded SDK Hardening**: `server.allowed_hosts` is now enforced globally via middleware (exempting `/healthz` and `/readyz`), CLI login fails closed in production when neither `server.public_base_url` nor `server.allowed_hosts` is set, MCP cache HMAC keys are derived via HKDF-SHA256 instead of reusing raw `master_encryption_key`, and embedded SDK callers using `gateway.WithPostgres(...)` now default to fail-closed `"production"` validation unless `gateway.WithEnvironment(...)` is specified (new options: `WithEnvironment`, `WithMasterEncryptionKey`, `WithSessionSecret`).
    - **Production Manifest Parity**: `deployments/docker-compose.prod.yml`, `deployments/helm/goroute/`, and `deployments/k8s/` now ship with Redis TLS, hardened container security contexts (no Redis `--requirepass` in argv), required Helm secrets, and verified `ai-gateway -validate-config` smoke checks.

16. **Tenant Identity Uniqueness, MCP Header Allowlists, FinOps Integrity & O(1) Outbox Gauges (Migrations `0051`, `0053`, `0054`)**:
    - **Migration `0051_identity_tenant_and_mcp_hardening`**: Enforces tenant-scoped uniqueness for user emails and JWT key mapping tuples, and adds per-server MCP client header allowlists. Runs a brief duplicate-email preflight on `users` — resolve any duplicate active `(org_id, lower(email))` rows before upgrading.
    - **Migration `0053_finops_integrity`**: Widens spend ledger identifiers to `TEXT` (metadata-only) and adds `settlement_id`, `recovered_estimated_micros`, and `settled_adjusted` bookkeeping for exactly-once stream settlement and sanitized provider token usage.
    - **Migration `0054_outbox_capacity_gauges`**: Creates single-row `outbox_capacity_gauges` for O(1) durable spend-outbox capacity admission and poison-row quarantine instead of scanning the outbox table.

### Rolling Upgrade Sequence (`0051`–`0057`)

1. Back up PostgreSQL, then run `gateway migrate --dry-run` to verify checksums and pending migrations without applying them.
2. Run `gateway migrate` before rolling new replicas. `0056_batch_job_leases` is strictly additive; `0057` performs a one-time deduplication scan before adding its unique constraint. `0051` locks `users` briefly for its duplicate-email preflight.
3. Roll replicas with `server.drain_delay` configured so `/readyz` returns `503 server_draining` before listeners close. Old and new binaries remain compatible across the `0051`–`0057` rollout; replicas without a promoted KEK still report `503 kek_not_staged`.
4. For batches, mount shared `ReadWriteMany` storage at `server.file_storage_dir` (or configure an object store) before enabling multi-replica workers. For PostgreSQL/Redis, finish TLS verification migration before removing the temporary insecure overrides.

### Rollback Flag Sunset Schedule

| Flag | Default | Permitted rollback use | Sunset |
| --- | --- | --- | --- |
| `batch.durable_workers` | `true` | Single-replica emergency only; never in HA. | Scheduled for removal in the next minor release. |
| `storage.allow_insecure_postgres_tls` | `false` | Temporary compatibility window while certificates are provisioned. | Remove after verified TLS rollout. |
| `storage.allow_insecure_redis_tls` | `false` | Staged migration to `rediss://` / mTLS only. | Remove after verified TLS rollout. |
| `cache.allow_insecure_redis_tls` | `false` | Staged migration to dedicated cache `rediss://` / mTLS only. | Remove after verified cache Redis TLS rollout. |
| `security.vault.allow_legacy_aad_fallback` | `false` | Temporary compatibility window during KEK rotation from pre-AAD ciphertexts. | Revert to `false` once KEK rotation completes. |
| `cache.max_l1_entries` | — | Silent deprecated alias for `cache.max_entries`. | Migrate before the next major release. |

---

## Upgrading from `v0.3.3` to `v0.3.4`

1. **No New Database Migrations**:
   - Schema migrations remained at `47` ordered `*.up.sql` files numbered `0001`–`0048` (prefix `0009` is historically unused and `0002_add_platform_modules` is the sole legacy up-only irreversible pair, so `SELECT COUNT(*) FROM schema_migrations` returned `47` with `MAX(filename) = 0048_model_pricing_history_modality.up.sql`).
2. **MCP Scalar Leaf DLP, `json.Number` Precision & Guardrail Telemetry Parity**:
   - MCP tool call/result guardrails (built-in `Engine` and external driver `Pipeline`) and all MCP transport decoders now use `dec.UseNumber()` so 64-bit integers (`> 2^53`, such as Snowflake or transaction IDs) never lose precision through `float64` rounding.
   - Unquoted JSON numeric leaves (such as Luhn-valid 16-digit PANs or numeric `blocked_patterns`) are now scanned across `block`, `audit`, and `redact` modes. In `redact` mode, matched numeric leaves are replaced with valid redacted JSON strings (e.g., `"[REDACTED_CARD]"`), while unmatched numbers remain exact JSON numeric literals.
   - MCP Hub routes (`/mcp`, `/mcp/{slug}`, `/mcp/toolsets/{slug}`) now record `guardrail.triggered` audit logs and emit `X-Gateway-Guardrail-Action` / `X-Gateway-Output-Redacted` HTTP headers matching `/v1/chat/completions`.
3. **Canonical Guardrail Action Precedence (`block > redact > audit`)**:
   - Enforced uniformly via `domain.PromoteGuardrailAction` across `Engine`, toxicity checks, `StreamRedactor`, `Pipeline`, MCP merges, and HTTP headers so a lower-severity `audit` match can never downgrade an earlier `redact` action within the same request or stream.
4. **Cross-Provider `reasoning_effort: "none"` Hardening**:
   - **OpenRouter**: Sends `reasoning: {"enabled": false}` instead of `{"exclude": true}` when reasoning is disabled so upstream reasoning models stop generating and billing reasoning tokens.
   - **OpenAI**: Excludes `-chat` variants (such as `gpt-5-chat-latest`) from reasoning-model handling and maps disabled reasoning effort per model generation (`"none"` on `gpt-5.1`+ / `gpt-6`, `"minimal"` on base `gpt-5`/`gpt-5-mini`/`gpt-5-nano`, `"low"` on `o1`/`o3*`/`o4*` and `gpt-5.*-codex`, omitted on non-reasoning models, `o1-mini`/`o1-preview`, and fixed-high `gpt-5*-pro`).
   - **Google Gemini**: Omits `thinkingConfig` cleanly on non-thinking models (`gemini-2.0-*`, `gemini-1.5-*`) instead of triggering upstream HTTP 400 errors, and clamps explicit `WithThinkingBudget(0)` on mandatory-thinking `gemini-2.5-pro` to Google's `128`-token floor (`includeThoughts: false`).

---

## Upgrading from `v0.3.2` to `v0.3.3`

1. **No New Database Migrations (Embedded SQL Fallback)**:
   - Schema migrations remained at `0001`–`0048` (`47` files; `0009` unused; `0002` is up-only legacy).
   - `migrations/embed.go` now embeds all `migrations/*.up.sql` files into `migrations.UpFS`. Both `gateway.WithPostgres(dsn)` and the standalone `ai-gateway` binary (`-migrate-only` and startup) automatically fall back to `migrations.UpFS` when no on-disk `migrations/` directory exists, and fail fast if migrations cannot be applied.
2. **Exact-Match & Semantic Cache Multi-Tenant Isolation**:
   - Exact-match response cache keys now unconditionally include `TeamID` (closing cross-team cache sharing on direct model aliases) and bind the caller's effective model allowlist (`allowedModelScope`) in both exact and semantic cache scopes across `/v1/chat/completions`, `/v1/messages`, and `/v1/responses`.
   - Custom Stage 1 Pre-Router aliases registered via `WithPreRouterAlias` (even without the `"router/"` prefix) are now automatically recognized as virtual aliases so model-allowlist scopes are included in cache keys.
   - **Operator Impact**: Expect a one-time cold cache warmup for team-scoped exact-match entries after upgrading from `v0.3.2`. No Redis index rebuild is required because exact-match keys use `{namespace}:kv:{org_tag}:{sha256}` and semantic scopes hash `(OrgID, TeamID, AllowedModelScope)` into the existing `TAG` field.
3. **Cross-Provider `reasoning_effort: "none"` & Gemini `thinking_budget: 0`**:
   - Setting `reasoning_effort: "none"` disables or minimizes reasoning without requiring a reasoning-capable deployment in router filtering or validation across Gemini (`thinkingBudget: 0` on 2.5 Flash, minimum `128` on 2.5 Pro, `MINIMAL` on 3.x/4.x, `includeThoughts: false`), OpenAI (forwards `"none"` on GPT-5/GPT-6, omits on non-reasoning models), Anthropic (suppresses extended thinking), OpenRouter (`reasoning.exclude: true`), Groq (`"none"` on Qwen/DeepSeek/QwQ, minimum supported `"low"` on `openai/gpt-oss-*` which still emits a small number of reasoning tokens, omitted on non-reasoning models), and Ollama (`"none"`).
   - Passing `thinking_budget: 0` on Gemini 2.5 Flash now sets `includeThoughts: false` and honors `json.Number` payloads from `extra_body`; on Gemini 3.x/4.x models using `thinkingLevel`, conflicting `thinking_budget` values are ignored.
4. **Go SDK (`pkg/gateway`) Pre-1.0 Pure Public API Consolidation (Breaking)**:
   - All exported `pkg/gateway` signatures that previously leaked `internal/` types (`internal/domain`, `internal/auth`, `internal/authz`, `internal/mcp`, `internal/a2a/pb`) have been replaced with self-contained public types, permanently enforced by the AST regression guard (`TestPublicAPISurfaceHasNoInternalTypeLeaks` in `pkg/gateway/public_api_surface_test.go`). External Go modules can now import and compile every SDK feature cleanly without workarounds.

   | `v0.3.2` (Removed / Changed) | `v0.3.3` Replacement |
   | --- | --- |
   | `AuthDecision.Identity` (`*domain.IdentityContext`) | `AuthDecision.Identity` (`*gateway.Identity`) |
   | `*domain.GatewayError` from `CustomAuthenticator` | `gateway.NewAuthError(statusCode, code, message)` (`*gateway.AuthError`) |
   | `KeyRotatedSecretEvent` / `KeySecretSink` (`internal/auth`) | Pure `gateway.KeyRotatedSecretEvent` / `gateway.KeySecretSink` |
   | `AuthzAction` / `AuthzRequest` / `AuthzDecision` / `CustomAuthorizer` (`internal/authz`) | Pure `gateway.AuthzAction` / `gateway.AuthzRequest` / `gateway.AuthzDecision` / `gateway.CustomAuthorizer` |
   | `RequestOption func(*domain.CanonicalChatRequest)` | `RequestOption func(*gateway.ChatRequest)` |
   | `ChatResult.Usage` (`domain.TokenUsage`), `ChatResult.Raw` (`domain.CanonicalChatResponse`) | `ChatResult.Usage` (`gateway.UsageInfo`), `ChatResult.Raw` (`gateway.ChatResponse`) |
   | `CallMCP` / `CallMCPTool` -> `*mcp.JSONRPCResponse` | `CallMCP` / `CallMCPTool` -> `*gateway.MCPResponse` (with `*gateway.MCPRPCError`) |
   | `SendA2AMessage` / `GetA2ATask` / `CancelA2ATask` (`*pb.*`) | `SendA2AMessage(..., gateway.A2AMessageRequest) (*gateway.A2AMessageResponse, error)`, `GetA2ATask` / `CancelA2ATask` -> `*gateway.A2ATask` |
   | `Completions` / `StreamCompletions` (`domain.CanonicalCompletionRequest`) | `CreateCompletion` / `StreamCompletion` (`gateway.CompletionRequest` -> `*gateway.CompletionResponse`) |
   | `ChatMessages` (`domain.CanonicalChatRequest`) | `ChatWithMessages` (`gateway.ChatRequest`) |
   | `IssueVirtualKey` (`domain.VirtualKey`) | `CreateVirtualKey` (`gateway.VirtualKeyRequest` -> `*gateway.VirtualKeyInfo`) |
   | `SpendSummary` (`*domain.SpendSummary`) | `GetSpendSummary` (`*gateway.SpendSummaryResponse`) |
   | `RegisterMCPServer` / `RegisterA2AAgent` (`domain.*`) | `AddMCPServer` / `AddA2AAgent` (`gateway.MCPServerConfig` / `gateway.A2AAgentConfig`) |
   | `Embeddings` / `Moderations` / `Responses` / `StreamResponses` / `AudioTranscription` / `AudioSpeech` / `Images` | `CreateEmbedding` / `CreateModeration` / `CreateResponse` / `StreamResponse` / `TranscribeAudio` / `CreateSpeech` / `CreateImage` |
   | `SystemIdentity` (unused struct) | `gateway.Identity` |

---

## Upgrading from `v0.3.1` to `v0.3.2`

1. **No New Database Migrations**:
   - Schema migrations remained at `0001`–`0048` (`47` files; `0009` unused; `0002` is up-only legacy). If upgrading directly from `v0.3.0`, follow the `v0.3.0` to `v0.3.1` migration runbook below (`0046`–`0048`) first.
2. **Embedded Go SDK (`pkg/gateway`) Security Hardening Changes**:
   - **`Client.WithKey(virtualKey)` Privilege Isolation**: Derived clients created with `WithKey` clear any inherited `masterKey` and receive `403` on `/admin/v1/*` routes. Use `Client.WithAdminKey(adminKey)` only when intentionally creating a privileged admin client, and `Client.AdminKey()` to read the root client's admin credential.
   - **Ephemeral Default Embedded `MasterAdminKey`**: Embedded `gateway.New()` generates a 256-bit `crypto/rand` ephemeral key (`sk-gw-admin-<hex>`) by default instead of activating `"sk-gw-master-admin-default-key-change-me"`. Retrieve it via `gw.AdminKey()`, or pin an explicit key with `WithMasterAdminKey(...)`, `GATEWAY_MASTER_ADMIN_KEY`, or `WithConfigFile(...)`.
   - **Scoped Loopback SSRF Targets**: Localhost `ModelEntry` targets, fault simulators, and `WithDemoMocksIfEnvMissing()` now allowlist only their exact `scheme://loopback-host:port` origin via `security.network.outbound_ssrf.allowed_loopback_targets` instead of enabling global private-network or plaintext HTTP access. Local integration tests calling arbitrary unregistered localhost MCP/A2A ports must opt in explicitly via `WithAllowPrivateNetworks()`.
   - **Fail-Closed `WithRemote` Option Validation**: Combining `WithRemote` with embedded-only options (`WithCustomAuthorizer`, `WithKeyRotationSecretSink`, `WithMasterAdminKey`, `WithRedis`, or `WithPostgres`) now fails fast at initialization instead of silently ignoring options.
   - **Global-by-Default SDK Guardrails**: `WithGuardrailScanner` applies across all organizations by default (`OrgID: "*"`) without touching PostgreSQL `guardrail_definitions` foreign keys; pass `WithGuardrailOrgID(orgID)` when restricting a scanner to a single tenant.
3. **Pre-Router Authorization, A2A Bridge Quotas & Streaming Guardrail Parity**:
   - Requests targeting `auto` or registered `router/<name>` virtual aliases re-authorize the resolved concrete `ModelGroup` against both `AllowedModels` RBAC and `CustomAuthorizer` at hop depth `0` (sync and streaming) before dispatch, and custom `router/<name>` aliases are recognized in budget upper-bound estimation.
   - OpenAI-to-A2A bridge calls (`POST /v1/chat/completions` with `model: "a2a/{slug}"`) now enforce `AuthzActionA2AInvoke` RBAC/`CustomAuthorizer` and Virtual Key RPM/TPM/concurrency quotas (`403`/`429`).
   - Layer 1 `post_call` guardrails run on SSE streams via bounded sliding-window + pre-`finish_reason` flush evaluation; `Client.StreamChat` now parses and returns mid-stream SSE error frames alongside partial results.

---

## Upgrading from `v0.3.0` to `v0.3.1`

1. **Apply Migrations `0046`–`0048`**:
   - Run `ai-gateway -migrate-only` (or allow startup auto-migration) before rolling new replicas.
   - `0046_seed_openai_moderation_models` idempotently seeds `openai/omni-moderation-latest` and `openai/text-moderation-latest` at attested `$0` pricing (`ON CONFLICT (id) DO NOTHING`).
   - `0047_kek_state` creates the authoritative `kek_state` singleton table (`id = 1`) tracking the active master KEK SHA-256 fingerprint and rotation version across replicas.
   - `0048_model_pricing_history_modality` adds `image_cost_micros_base`, `image_cost_micros_hd`, `audio_stt_cost_micros_per_second`, and `audio_tts_cost_micros_per_1k_chars` to `model_pricing_history` so custom catalogue creates and modality-only updates persist full pricing audit trails.
2. **Multi-Replica KEK Rotation Runbook (`stage → dry-run → rotate → retire`)**:
   - **Stage**: Add the new 64-hex master KEK to `auth.previous_master_encryption_keys` (`GATEWAY_PREVIOUS_MASTER_ENCRYPTION_KEYS`) on every replica and roll pods so each replica registers the staged fingerprint heartbeat.
   - **Dry-Run**: Call `POST /admin/v1/security/rotate-kek?dry_run=true` with `{"new_master_key":"<64-hex>"}` and verify `verified: true` and `all_staged: true`.
   - **Rotate**: Call `POST /admin/v1/security/rotate-kek` with `{"new_master_key":"<64-hex>"}`. If Redis heartbeats are unreachable, the gateway fails closed with `503 kek_staging_unverifiable`; if any live replica has not staged the key, it fails closed with `409 kek_not_staged` (unless `force_unstaged: true` is explicitly passed and audited under `security.kek.rotate.forced`). Replicas without the promoted key report `503 kek_not_staged` on `/readyz`.
   - **Retire**: Move the new KEK to `GATEWAY_MASTER_ENCRYPTION_KEY`, keep the old key in `GATEWAY_PREVIOUS_MASTER_ENCRYPTION_KEYS` for one rollout, then remove the old key.
3. **Strict Admin JSON, Attested `$0` Admission & A2A Streaming Defaults**:
   - Safety-critical admin mutation routes (including key rotation/block and catalogue CRUD) reject unknown JSON keys with `400 unknown_field` (configurable via `server.admin_strict_json`: `"enforce"` | `"warn"` | `"off"`), with recursive nested path detection in `"warn"` mode.
   - `finops.attested_zero_cost_admission` defaults to `"allow"` so attested `$0` local/free models remain reachable via `budget_fallbacks` or direct calls even when monetary budgets are exhausted while preserving RPM/TPM/concurrency quotas (set `"deny"` to block `$0` models once monetary budget is exhausted).
   - Chat completions default to `mcp.tool_execution_default: "server"` for backwards compatibility; callers that handle tool execution locally can send `X-Gateway-Tool-Execution: client`, `X-Gateway-MCP-Auto-Execute: false`, or `goroute_extensions.tool_execution: "client"`.
   - A2A agents advertising `capabilities.streaming: true` in `agent_card_json` now stream incrementally (`X-A2A-Stream-Mode: upstream`) governed by `a2a.stream_idle_timeout` (`120s`), `a2a.stream_max_duration` (`15m`), and `a2a.stream_outbound_guardrails` (`incremental|buffered`); non-streaming agents fall back automatically (`X-A2A-Stream-Mode: emulated`).
4. **HA Rolling-Restart Drain, Shared File Storage & Accounting Fixes**:
   - Configure `server.drain_delay` (`GATEWAY_SERVER_DRAIN_DELAY`, default `5s` in the Helm chart) so `/readyz` flips to `503 server_draining` immediately on `SIGTERM` before HTTP/gRPC listeners close, enabling zero-dropped-request rolling restarts behind active health-checked load balancers.
   - Replicas now deregister their KEK heartbeat from Redis on graceful shutdown (`KEKCoordinator.Stop`), eliminating stale replica counts during KEK dry-runs immediately after pod restarts.
   - Multi-replica deployments using `/v1/files` and `/v1/batches` should mount a shared RWX volume and configure `server.file_storage_dir` (`GATEWAY_FILE_STORAGE_DIR`; Helm `filesStorage.enabled: true` + `filesStorage.existingClaim`).
   - Attested `$0` batch inputs now bypass monetary budget exhaustion when `finops.attested_zero_cost_admission: "allow"`, audio/moderation spend events populate `resolved_model` from the winning deployment's canonical model name, and PostgreSQL virtual key reads populate `created_at` consistently across `/v1/key/info` and `/admin/v1/keys`.

---

## Upgrading from `v0.2.0` to `v0.3.0`

1. **Apply Migrations `0043`–`0045`**:
   - Run `ai-gateway -migrate-only` (or wait for startup auto-migration) before rolling new replicas.
   - `0043_seed_gemini_models` idempotently seeds baseline Google Gemini chat and embedding models (`gemini-2.5-flash`, `gemini-2.5-pro`, `gemini-2.5-flash-lite`, `gemini-embedding-001`) with verified micro-dollar pricing (`ON CONFLICT (id) DO NOTHING`).
   - `0044_simplify_guardrails` adds `guardrail_policies.blocked_patterns` and `guardrail_definitions.enabled`, and drops deprecated tables (`guardrail_bindings`, `tool_policies`, `daily_guardrail_metrics`, `daily_guardrail_usage_units`, `spend_log_guardrails`) and `sensitive_route_target` columns (reversible via `0044_simplify_guardrails.down.sql`).
   - `0045_a2a_agent_is_public` adds `a2a_agents.is_public BOOLEAN NOT NULL DEFAULT FALSE`.
2. **Migrate Legacy External Guardrail Drivers (`0044`)**:
   - The 13 legacy/third-party guardrail drivers (`code_execution`, `content_filter`, `custom_code`, `decision_model`, `guardrails_ai`, `lakera_v2`, `llm_judge`, `mcp_security`, `pangea`, `presidio`, `tool_permission`, `tool_policy`, `router_lb`, `scanner`) have been removed. Migrate external guardrail integrations to `generic_http` webhooks or `openai_moderation`, and use `guardrail_policies.blocked_patterns` for built-in regex blocking.
   - Runtime `os.environ/` expansion in `generic_http` guardrail configs has been removed (startup YAML seeding still expands `os.environ/` into Vault-encrypted `secrets`), and nested cleartext credential keys in guardrail `config` are rejected.
3. **Opt In Public A2A Agents (`0045`)**:
   - Unauthenticated `GET /.well-known/agent-card.json` is now fail-closed and serves only the generic hub card by default. If you rely on unauthenticated public discovery for specific A2A agents, set `is_public: true` on those agents via `POST`/`PUT /admin/v1/a2a/agents` or the `AgenticView` UI.
   - Task operations under `/a2a/v1/agents/{agentSlug}/tasks/{taskID}` now strictly enforce `task.AgentID == agent.ID` (`404` on cross-agent access).
4. **Verify Browser OIDC SSO & Outbound Webhook Redirects**:
   - Browser OIDC login binds state to an `HttpOnly; Secure; SameSite=Lax` `goroute_sso_state` cookie verified in constant time on `/callback` (configure `server.public_base_url` with `https://` in production; `http://localhost` continues to work in modern browsers).
   - Non-interactive outbound webhooks (SIEM, key rotation, external authorizer, guardrail drivers, A2A outbox, OIDC/OAuth2 back-channel) no longer follow HTTP `3xx` redirects (`http.ErrUseLastResponse`); ensure configured webhook URLs point directly to their canonical endpoints.
   - Semantic cache keys now partition by `TeamID` in addition to `OrgID`, and caller `X-Gateway-Cache-Similarity` overrides cannot relax matching below `cache.semantic.similarity_threshold`.

---

## Upgrading from `v0.1.0` to `v0.2.0`

1. **Apply Migration `0042_seed_ollama_models`**:
   - Run `ai-gateway -migrate-only` (or wait for startup auto-migration) before rolling new replicas. Migration `0042` idempotently seeds baseline local Ollama models (`ollama/qwen2.5:0.5b` and `ollama/all-minilm:latest`) at `0 µ$` default cost using `ON CONFLICT (id) DO NOTHING`.
2. **Switch Telemetry Collection from Prometheus `/metrics` to Pure OpenTelemetry (`OTLP/HTTP`)**:
   - `GET /metrics`, `deployments/prometheus/prometheus.yml`, and legacy `gw_*` / `gateway_*_total` metric names were removed in `v0.2.0`.
   - Configure the top-level `otel:` section (or standard `OTEL_*` / `GATEWAY_OTEL_*` env vars) to export Traces, Metrics (`gen_ai.*`, `gateway.*`), and opt-in Logs over OTLP/HTTP directly to an OpenTelemetry Collector or OTLP-compatible backend.
3. **Update Response Cache Configuration & Redis Version (`redis:8-alpine` for Semantic Caching)**:
   - Dual-tier L1+L2 Redis Lua epoch caching, raw SSE chunk-array stream caching, and `router.cache_aware_routing` were removed. Select a single backend via `cache.type`: `"local"` (default), `"redis"`, or `"redis-semantic"` (requires Redis 8+ with RediSearch). Legacy `cache.max_l1_entries` remains supported as a silent deprecated YAML alias for `cache.max_entries`.
4. **Review Loopback Custom `BaseURL` RBAC**:
   - When `security.network.outbound_ssrf.allow_loopback_http` is enabled, creating/rotating/validating custom `BaseURL` provider credentials now requires `platform_admin` role (matching `allow_private_networks` and `allowed_private_cidrs`). Caller-supplied `keep_alive` extra params on Ollama chat requests are automatically stripped to protect shared GPU VRAM.

---

## Release Baseline (`v0.1.0`)

`v0.1.0` established the baseline (`0001`–`0041`) with OpenAPI-first provider consolidation (`0037_prune_unsupported_providers`), the UI-selectable 5-release MCP YAML schema engine (`0038_mcp_runtime_spec`), vendor-neutral OIDC-only federation (`0039`–`0040`), 19-feature action-based authorization parity (`0041_authorization_parity`), production routing hardening (`0036`), rolling KEK decryption (`auth.previous_master_encryption_keys`), and transactional secret sinks (`webhook`, `vault_kv2`). Run `ai-gateway -migrate-only` (or wait for startup migration completion) before rolling new replicas. Before restarting replicas that use AWS RDS IAM, check that the PostgreSQL DSN verifies the server certificate; image, speech, and individual batch requests enforce applicable descriptor limits before provider dispatch. See the [API reference](./API_REFERENCE.md#budgeted-caller-modality-coverage) for endpoint behavior.

## 1. Summary of Security & Behavior Invariants (`v0.4.0`)

1. **Ambient Cloud IAM Is Disabled by Default (`auth.allow_ambient_cloud_iam: false`)**:
   - AWS RDS IAM no longer consumes ambient host/pod metadata credentials automatically unless `auth.allow_ambient_cloud_iam: true` is explicitly configured (or explicit static credentials are supplied).
2. **Issuer-Bound OIDC Identities (`(org_id, oidc_issuer, oidc_subject)`)**:
   - Data Plane JWT and Control Plane OIDC bindings now isolate subjects per issuer via `users.oidc_issuer` and unique index `idx_users_org_issuer_subject`.
   - Legacy rows with empty `oidc_issuer` resolve only when exactly one trusted issuer can be determined unambiguously for the tenant; multi-issuer deployments require explicit administrator issuer binding.
3. **Conflicting Inbound Credentials Fail Closed (`400`)**:
   - Presenting different credentials simultaneously across supported sources (e.g., mismatched `Authorization` bearer token and `X-API-Key` / configured `auth.custom_api_key_header`) is rejected with `400 ambiguous_gateway_credentials`.
4. **Scheduled Key Auto-Rotation Delivery & Rolling Master KEK Transition**:
   - Keys with `rotation_interval_sec > 0` remain untouched unless `auth.key_rotation_delivery_url` + `auth.key_rotation_delivery_token`, a declarative `auth.key_rotation_sink` (`webhook`, `vault_kv2`), or a Go SDK `KeySecretSink` is configured. All HTTPS sinks run behind `internal/security/network` SSRF protections, reuse encrypted staged secrets (`virtual_keys.staged_key_dek`) across transient failures, and promote only after a `2xx` ACK.
   - During zero-downtime `POST /admin/v1/security/rotate-kek` transitions, database DEKs (including `staged_key_dek`) are re-wrapped atomically; configure `auth.previous_master_encryption_keys` during rolling replica restarts so peers can decrypt both previous and newly re-wrapped DEKs until all pods share the new primary key.
5. **Vendor-Neutral OIDC-Only Authentication & Migrations `0039`–`0040`**:
   - Proprietary SSO presets (`google`, `microsoft`, `okta_id_jag`), symmetric `auth.jwt_secret` (`HS256` data-plane/control-plane verification), reverse-proxy header auth (`auth.proxy_auth`), and local operator password endpoints (`/auth/login`, `/auth/password`, `auth.ui_username`/`ui_password`, `auth.enable_hibp_check`) are removed in favor of standard asymmetric OIDC + PKCE `S256` (e.g., Keycloak 26). Migration `0039_drop_user_credentials` drops the legacy `user_credentials` table, and Migration `0040_operator_sessions_oidc_metadata` adds `provider_id`, `encrypted_id_token`, and `encrypted_id_token_dek` on `operator_sessions` for seamless RP-Initiated Logout (`id_token_hint`). Emergency break-glass access remains available via `GATEWAY_MASTER_ADMIN_KEY`.
   - In production (`GATEWAY_ENV=production`), `auth.session_secret` must be at least 32 bytes, `server.public_base_url` (or explicit HTTPS `redirect_url`) is required when SSO is enabled, all `auth.oidc_issuers[]` require an `audience`, `server.cors_allowed_origins` rejects `"null"`, `"*"`, and non-HTTPS `http://` origins, and global `allow_private_networks`, `allow_insecure_http`, and `allow_loopback_http` are rejected (use explicit `allowed_private_cidrs` with prefix `>= /8` IPv4 / `>= /7` IPv6 and no overlap with loopback, link-local, multicast, or cloud IMDS ranges for internal VPC endpoints).
   - For local development with HTTP IdPs (such as Docker Keycloak on `http://localhost:8081`), enable `security.network.outbound_ssrf.allow_loopback_http: true` (`GATEWAY_ALLOW_LOOPBACK_HTTP=true`).
6. **AWS RDS IAM Requires TLS Verification (`sslmode=verify-full` / `verify-ca`)**:
   - When `storage.rds_iam.enabled: true`, every PostgreSQL connection candidate must verify the server certificate. Use `sslmode=verify-full` or `verify-ca`. The gateway rejects unverified TLS or plaintext fallback before dialing.
7. **Authorization Parity & Hardening (Migration `0041_authorization_parity`)**:
   - **Mandatory `allowed_routing_tags` & `allowed_deployments` Filtering**: Non-empty `allowed_routing_tags` on a Virtual Key, Project, or Team now unconditionally prune candidate deployments in `FilterPipeline` even when a request omits routing tag headers (returning `403 deployment_restricted` when no active deployments qualify). Explicit `allowed_deployments` allowlists intersect across Key, Project, and Team scopes.
   - **Direct `/mcp` Tool Allowlists**: Keys, Projects, and Teams support 3-state `allowed_mcp_servers`, `allowed_mcp_tools`, and `allowed_mcp_toolsets`, enforced on direct `/mcp`, `/mcp/{serverSlug}`, `/mcp/toolsets/{slug}`, and progressive discovery (`tools/list` hides denied tools; `tools/call` returns `403 mcp_tool_restricted`). The legacy `tool_policies` table was dropped in `0044_simplify_guardrails`.
   - **Unified Access Groups & SSO Group-to-Role Sync**: Access Groups (`/admin/v1/access-groups` and `/admin/v1/model-access-groups`) and `AccessGroupRule` now grant `allowed_mcp_servers`, `allowed_mcp_tools`, and `allowed_a2a_agents` alongside models. SSO providers and OIDC issuers support `claim_mapping.groups`, `group_role_mappings`, `group_team_mappings`, `role_mapping_strategy`, and opt-in `sync_roles_on_login: true` (revoking stale sessions on role change/demotion).
   - **Custom Post-Auth Authorization & Audit SIEM Sink**: Embedded SDK callers can attach `gateway.WithCustomAuthorizer`; standalone deployments can configure `auth.external_authorizer` (`webhook` or `opa`, fail-closed by default) and `audit.siem_webhook` (async HMAC-signed batch export), both strictly guarded by `internal/security/network`. All A2A endpoints (`SendMessage`, `GetTask`, `ListTasks`, `CancelTask`, `SubscribeTask`) enforce both A2A RBAC and `CustomAuthorizer`, and MCP/A2A admin mutations record redacted `before`/`after` audit diffs.
   - **Least-Privilege `viewer` Separation, `X-Gateway-Client-App`, and Deterministic Org-Policy `403`s**: `role: "viewer"` is now restricted to Data Plane and Self-Service routes by default (`org_viewer` remains the dedicated org-scoped Control Plane read-only auditor role; set `auth.allow_viewer_control_plane_read: true` only if legacy `viewer` Control Plane reads are required). `allowed_client_apps` is enforced via `X-Gateway-Client-App` (fallback `X-Client-App`), requiring the header (`403 client_app_required`) whenever an explicit non-wildcard allowlist is configured or `auth.require_client_app_header: true`. When an organization provider subscription or model availability policy disables all active deployments in a group, routing now returns deterministic `403 provider_not_subscribed` / `403 model_disabled_by_org_policy` instead of `503 all_deployments_unavailable`.
8. **Single-Backend Response Caching (`local` | `redis` | `redis-semantic`) & Redis 8 Upgrade**:
   - **Clean Single-Backend Config (`cache.type`)**: Dual-tier L1+L2 response caching with Redis Lua epochs, `router.cache_aware_routing`, and `v0.1` raw SSE chunk-array stream caching have been removed. Configure one backend per deployment via `cache.type`: `"local"` (default), `"redis"`, or `"redis-semantic"`. Legacy `cache.max_l1_entries` remains supported as a silent deprecated YAML alias for `cache.max_entries`.
   - **Embeddings Excluded by Default**: `cache.excluded_call_types` defaults to `["embedding"]` so batched embeddings cannot evict shared Redis rate-limit or budget keys. Set `cache.excluded_call_types: []` (and optionally a dedicated `cache.redis_addr` + `cache.redis_tls: true`) to opt in.
   - **Redis 8+ for Semantic Vector Search**: `cache.type: "redis-semantic"` requires Redis 8+ (or Redis Stack with RediSearch). If you change `cache.semantic.embedding_model` to a model with a different vector dimension, rotate `cache.semantic.index_name` or run `FT.DROPINDEX <index_name> DD` (GoRoute detects dimension mismatches via `FT.INFO` and logs an actionable error instead of corrupting the index).
   - **OpenTelemetry (OTLP/HTTP) Only, Standard Resource/Env Support, Default-On Filtered Logs & Pure Dot-Separated Metrics (`v0.4.0`)**: Prometheus `/metrics` scraping, `deployments/prometheus/prometheus.yml`, and legacy `gw_*` / `gateway_*_total` metric names have been removed (including renaming `vault_decrypt_failures_total` → `gateway.vault.decrypt_failures` and `vault_legacy_aad_fallback_total` → `gateway.vault.legacy_aad_fallback` to align with `deployments/monitoring/prometheus-alerts.yaml`). GoRoute supports **pure OpenTelemetry OTLP/HTTP (`http/protobuf`) only** — emitting **Traces**, **Metrics**, and post-scrub **Logs** (`otel.logs.enabled` changed from opt-in to default `true` in `v0.4.0` when `otel.enabled: true`, gated by `otel.logs.min_level: info` and optional `otel.logs.sample_ratio`; set `otel.logs.enabled: false` or `OTEL_LOGS_EXPORTER=none` if your collector does not accept `/v1/logs`; legacy `tracing:` YAML emits a deprecation warning and preserves `logs.enabled: false`). Standard `OTEL_SDK_DISABLED`, `OTEL_RESOURCE_ATTRIBUTES`, `OTEL_EXPORTER_OTLP_{PROTOCOL,TIMEOUT,COMPRESSION}`, per-signal `*_HEADERS`/`*_TIMEOUT`/`*_COMPRESSION`, and `OTEL_*_EXPORTER` env vars are supported. Connect any external observability platform on top of OTLP/HTTP directly or via an OpenTelemetry Collector. `GET /admin/v1/observability/metrics` remains available strictly for the embedded Operator Web UI and now includes OTLP export health (`otel_export_errors`, `otel_export_last_error`, `otel_export_last_success_at`, `otel_export_by_signal`).

---

## 2. Database Migrations (`0022`–`0057`)

Run migrations with the `migrate` subcommand (verify pending checksums first with `--dry-run`) before rolling gateway pods (`-migrate-only` remains available as a legacy flag):

```bash
ai-gateway migrate --dry-run -config /etc/goroute/config.yaml
ai-gateway migrate -config /etc/goroute/config.yaml
```

| Migration | Schema & Behavioral Summary |
| :--- | :--- |
| `0022_realtime_and_batch_quotas` | Adds `estimated_tokens`, `reserved_cost_micros` on `batches`; `batch_enqueued_token_limit` on `organizations`, `teams`, `users`, `virtual_keys`. |
| `0023_soft_budgets_and_fallbacks` | Adds `soft_budget_micros`, `throttle_on_budget_exceeded`, and `budget_fallbacks` JSONB across orgs, teams, users, and virtual keys. |
| `0024_jwt_key_mappings_and_oidc_index` | Creates `jwt_key_mappings` and `idx_users_org_oidc_subject`. |
| `0025_key_rotation_grace` | Creates `virtual_key_deprecated_hashes` and adds `rotation_interval_sec`, `key_rotation_at`, `key_type` on `virtual_keys`. |
| `0026_access_group_rules` | Creates `access_group_rules` for attribute-based dynamic access policies. |
| `0027_team_memberships_and_projects` | Creates `team_memberships` and `projects` tables and adds `project_id` / membership budget scoping to `virtual_keys`. |
| `0028_scim_and_impersonation` | Adds `scim_external_id`, `scim_active` on `users` (`idx_users_org_scim_external_id`) and `can_impersonate` on `virtual_keys`. |
| `0029_quota_policies` | Creates `quota_policies` for per-model and multi-scope `rpm`/`tpm`/`itpm`/`otpm`/`tpd`/concurrency/session/budget limits. |
| `0030_multi_window_budgets` | Creates `budget_window_limits` (`daily`, `weekly`, `monthly`, `rolling_24h`) plus `temp_budget_increase_micros`, `temp_budget_expires_at`, and `self_serve_budget_policy`. |
| `0031_end_users_tags_and_access_groups` | Creates `end_users`, `tags`, `model_access_groups`, and `model_access_group_members`, plus contextual attribution/limits columns. |
| `0032_ptu_team_shares` | Creates `deployment_ptu_shares` and `priority_classes` for PTU reservation/borrowing and priority-weighted capacity control. |
| `0033_operator_sessions_and_passwords` | Creates `user_credentials` (`scrypt` hash, lockout tracking) and `operator_sessions` (`csrf_token`, expiration, revocation). |
| `0034_auth_quota_reconciliation` | Adds `users.oidc_issuer` (`idx_users_org_issuer_subject`), `virtual_keys` staged rotation columns, `spend_logs` attribution columns (`project_id`, `model_access_group_ids`, `matched_quota_policy_ids`), and `budget_window_limits.rolling_hold_micros` / `rolling_hold_expires_at` with 24h backfill. |
| `0035_production_governance_hardening` | Adds `teams.team_member_permissions`, `audit_logs.before_value`/`after_value`, and virtual key lifecycle columns (`last_rotated_at`, `rotation_count`, `revoked_at`, `revoked_by`, `expiry_alert_sent_days`). |
| `0036_production_routing_hardening` | Adds `model_deployments.{max_parallel_requests,itpm_capacity,otpm_capacity}`, `model_groups.{drop_unsupported_params,disable_cooldowns,saturation_fallbacks}`, `quota_policies.rpd_limit`, `virtual_keys.{min_priority_rank,allowed_routing_tags}`, `teams.{min_priority_rank,allowed_routing_tags}`, `guardrail_policies.sensitive_route_target`, and `guardrail_definitions.sensitive_route_target`. |
| `0037_prune_unsupported_providers` | Prunes legacy non-4-provider deployments/models/credentials, removes `provider_credentials.{azure_deployment_name,api_version}` and `global_models.rerank_cost_micros_per_search_unit`, deletes removed cloud guardrail drivers, and seeds default Groq/OpenRouter models. |
| `0038_mcp_runtime_spec` | Creates `mcp_runtime_settings` (`active_protocol_version` defaulting to `'2026-07-28'`, `strict_schema_validation`, `updated_by`, `updated_at`) backing live UI/API MCP specification switching. |
| `0039_drop_user_credentials` | Drops legacy local password `user_credentials` table cleanly as part of the vendor-neutral OIDC-only migration. |
| `0040_operator_sessions_oidc_metadata` | Adds `provider_id`, `encrypted_id_token`, and `encrypted_id_token_dek` to `operator_sessions` for multi-provider logout routing and Vault-encrypted `id_token_hint` RP-Initiated Logout. |
| `0041_authorization_parity` | Adds `allowed_deployments`, `allowed_mcp_tools`, `allowed_mcp_toolsets` (`virtual_keys`, `teams`, `projects`), Project `allowed_routing_tags`/`allowed_mcp_servers`/`allowed_a2a_agents`, Unified Access Group MCP/A2A grants (`access_group_rules`, `model_access_groups`), and composite `audit_logs` indexes for server-side filtering and cursor pagination. |
| `0042_seed_ollama_models` | Idempotently seeds baseline self-hosted Ollama models (`ollama/qwen2.5:0.5b`, `ollama/all-minilm:latest`) at `0 µ$` default cost (`pricing_status = 'verified'`). Rollback safely deletes seeded rows only when unreferenced by `model_deployments` and `org_model_policies`. |
| `0043_seed_gemini_models` | Idempotently seeds verified baseline Google Gemini models (`gemini/gemini-2.5-flash`, `gemini/gemini-2.5-pro`, `gemini/gemini-2.5-flash-lite`, `gemini/gemini-embedding-001`) with exact integer micro-dollar pricing; rollback deletes seeded rows only when unreferenced by `model_deployments` or `org_model_policies`. |
| `0044_simplify_guardrails` | Consolidates guardrails to the built-in organization policy (`guardrail_policies` with `blocked_patterns`) and external definitions (`guardrail_definitions` with `enabled` migrated from `status`). Drops `guardrail_bindings`, `tool_policies`, `daily_guardrail_metrics`, `daily_guardrail_usage_units`, `spend_log_guardrails`, and `sensitive_route_target`. |
| `0045_a2a_agent_is_public` | Adds `is_public BOOLEAN NOT NULL DEFAULT FALSE` to `a2a_agents` so unauthenticated `GET /.well-known/agent-card.json` discovery is fail-closed across multi-tenant organizations unless an agent explicitly opts in. |
| `0046_seed_openai_moderation_models` | Idempotently seeds `openai/omni-moderation-latest` and `openai/text-moderation-latest` at attested `0 µ$` pricing (`ON CONFLICT (id) DO NOTHING`). |
| `0047_kek_state` | Creates singleton `kek_state` table (`id = 1`) persisting the authoritative master KEK SHA-256 fingerprint and rotation version across multi-replica pods. |
| `0048_model_pricing_history_modality` | Adds modality cost columns (`image_cost_micros_base`, `image_cost_micros_hd`, `audio_stt_cost_micros_per_second`, `audio_tts_cost_micros_per_1k_chars`) to `model_pricing_history`. |
| `0049_auth_invalidation_events` | Creates `auth_invalidation_events` and per-replica `auth_invalidation_cursors` so security mutations replay durably after Redis outage, Pub/Sub disconnect, or restart. |
| `0050_stream_accounting_sessions` | Creates `stream_accounting_sessions` to persist `request_started` before streaming content and recover abandoned streams as `abandoned`. |
| `0051_identity_tenant_and_mcp_hardening` | Enforces tenant-scoped uniqueness for user email and JWT key mapping tuples, and adds per-server MCP client header allowlists. |
| `0052_quota_reservation_recovery` | Creates `quota_recovery_operations` so interrupted quota admission compensation can be recovered after restart. |
| `0053_finops_integrity` | Widens spend ledger identifiers to `TEXT` (metadata-only) and adds exactly-once stream settlement bookkeeping. |
| `0054_outbox_capacity_gauges` | Creates `outbox_capacity_gauges` for O(1) durable spend-outbox capacity admission instead of scanning the outbox. |
| `0055_audit_siem_outbox` | Creates the durable, leased `audit_siem_outbox` table used as the crash-safe external SIEM delivery queue. |
| `0056_batch_job_leases` | Adds `lease_owner`, `lease_until`, `attempt_count`, `checkpoint_line`, and `last_error` to `batches` plus a partial claim index. |
| `0057_pricing_uniqueness_and_ledger_indexes` | Deduplicates `(global_model_id, pricing_version)` and adds `uq_model_pricing_history_model_version`, plus retention/range indexes on `spend_logs` and `audit_logs`. |

> [!IMPORTANT]
> **Security Hardening Default Changes (`0045`):**
> - `GET /.well-known/agent-card.json` serves only the generic gateway hub card unless a requested A2A agent explicitly sets `is_public: true`.
> - `X-Gateway-Cache-Similarity` can only tighten matching above the configured `cache.semantic.similarity_threshold` floor, and semantic cache partitioning binds `TeamID` alongside `OrgID`.
> - Runtime `generic_http` guardrail headers/tokens no longer expand host environment variables from DB-persisted config (startup YAML seeding continues expanding env references).
> - OIDC SSO callbacks require the `HttpOnly` browser-bound `goroute_sso_state` cookie issued by `/auth/sso/{provider}/login`.

All columns added in `0036_production_routing_hardening` are nullable or defaulted idempotently (`ADD COLUMN IF NOT EXISTS`) with safe zero/false defaults:
- `allow_strategy_override: false` and `debug_routing_headers: false` ensure untrusted request strategy overrides and diagnostic fallback error headers remain off unless explicitly opted in.
- `min_priority_rank` defaults to `0` and `allowed_routing_tags` defaults to `{}` (unrestricted until configured).

---

## 3. Rolling 24-Hour Budget Upgrade & Cold Recovery Boundary

During upgrade (`0034`), existing `rolling_24h` rows in `budget_window_limits` are handled safely without losing pre-existing spend enforcement:
- For scopes with attributable 24-hour history in `spend_logs` (`org`, `team`, `user`, `key`, `team_member`, `end_user`, `tag`), `spent_micros` is reconciled to trailing 24-hour spend.
- For scopes without attributable history (such as historical pre-`0034` project or model-access-group counters), any nonzero `spent_micros` is preserved in `rolling_hold_micros` with a 24-hour `rolling_hold_expires_at` deadline.

**Operational Recovery Boundary**:
- PostgreSQL `spend_logs` is the source of truth for **persisted settled spend** within the trailing 24 hours.
- If Redis loses all keys or loses only the `rolling_24h` 5-minute bucketed Hash (`gw:dq:{org:<orgID>}:roll24h:v2:<entity>:buckets`), admission detects the missing hash and atomically reloads up to 288 five-minute buckets of trailing 24h spend from PostgreSQL (`GROUP BY` 5-minute bucket) inside the `{org:<orgID>}` hash slot.
- **Limitation**: Unsettled in-flight reservations or settlements that existed *only* in Redis prior to flush/crash cannot be reconstructed from PostgreSQL `spend_logs`. Older Redis entries keyed by request ID can temporarily count alongside persisted spend if recovery runs while older replicas are still settling requests. Those entries age out of the 24-hour window.

---

## 4. Migration `0034` Rollback Preflight & Conflict Resolution

`migrations/0034_auth_quota_reconciliation.down.sql` executes inside a single transaction and acquires `LOCK TABLE users IN SHARE ROW EXCLUSIVE MODE` before altering indexes.

Because `v0.1.0` allows two different issuers (`oidc_issuer`) within the same `org_id` to hold the same `oidc_subject`, rolling back `0034` back to the pre-`0034` unique index `(org_id, oidc_subject)` **fails safely** if duplicate nonempty `(org_id, oidc_subject)` rows exist:

```text
cannot rollback migration 0034: duplicate nonempty (org_id, oidc_subject) bindings exist ...
resolve conflicting bindings explicitly before retrying rollback
```

### Resolving Duplicate Subjects Before Rollback

1. Inspect conflicting `(org_id, oidc_subject)` rows:
   ```sql
   SELECT id, org_id, email, oidc_issuer, oidc_subject
   FROM users
   WHERE (org_id, oidc_subject) IN (
       SELECT org_id, oidc_subject
       FROM users
       WHERE oidc_subject IS NOT NULL AND oidc_subject <> ''
       GROUP BY org_id, oidc_subject
       HAVING COUNT(*) > 1
   )
   ORDER BY org_id, oidc_subject, id;
   ```
2. Explicitly update or clear/deactivate the redundant binding(s) (never delete active audit-referenced users blindly), verify `COUNT(*) = 0` duplicates remain, and then re-run down migration `0034`.

---

## 5. Post-Upgrade Verification Checklist

1. Confirm `/readyz` returns `HTTP 200` on all gateway replicas.
2. Confirm Control Plane `/ui/` loads with strict CSP (`script-src 'self'`) and expected OIDC SSO providers under `/auth/sso/providers`.
3. If using AWS RDS IAM via host/pod credentials, verify `auth.allow_ambient_cloud_iam: true` is set in your config.
4. Run `make test-postgres` and `make test-e2e-strict` against staging before production rollout; see the [Testing Guide](./TESTING.md).

---

## 6. Budget & Quota Compatibility Flags

The following process-level environment variables tune fail-closed budget and
quota enforcement:

- `GATEWAY_FINOPS_A2A_DEFAULT_RESERVE_MICROS` (default `10000`, i.e. `$0.01`):
  conservative per-invocation reservation for unpriced A2A agents. Unattested
  zero-cost A2A requests never strip configured budgets; they reserve this floor
  unless `finops.attested_zero_cost_admission: deny`, in which case they are
  rejected.
- `GATEWAY_MAX_AUTO_END_USERS_PER_ORG` (default `10000`): caps automatic
  `end_users` row creation per organization. Set to `0` to disable automatic
  provisioning entirely, or a negative value for the previous unbounded behavior.
- `GATEWAY_RATE_LIMIT_MAX_SESSIONS_PER_KEY` (default `64`): caps the number of
  active `X-Gateway-Session-Id` values tracked per virtual key so header rotation
  cannot evade per-session budgets.

`rate_limit.enabled: false` now disables only RPM/TPM/RPD/TPD/concurrency and
iteration enforcement. Monetary budgets configured on keys, teams, users,
organizations, descriptors, and agents remain strictly enforced.

---

## 7. Strict Configuration, Redis TLS & Migration Checksums

1. **Strict YAML and environment parsing**:
   - Configuration YAML is now decoded with unknown-field rejection. Remove misspelled or unsupported keys (for example `auth.typo_field`) before upgrading; startup fails with the offending field name.
   - Numeric, boolean, and duration environment variables (such as `GATEWAY_PORT=abc`) now fail configuration loading instead of silently retaining defaults. Fix malformed environment overrides.
   - `server.admin_strict_json` accepts only `off`, `warn` (default), or `enforce`, and is overridable via `GATEWAY_SERVER_ADMIN_STRICT_JSON`.
   - Outside development/test, OIDC/JWKS/introspection/SSO endpoints, SIEM and alert webhooks, and `a2a.trusted_card_jwks` URLs must use `https://`.
2. **Legacy `database:` / `redis:` YAML blocks**:
   - Top-level `database:` and `redis:` blocks remain accepted for `pkg/gateway/sdk.go` compatibility but are deprecated and emit a structured warning. Migrate to `storage.postgres_dsn`, `storage.redis_addr`, and `storage.redis_addrs`.
3. **Removed inert setting**:
   - `mcp.allowed_stdio_binaries` was never enforceable while stdio remains unsupported and has been removed from the configuration schema. Remove it from existing configuration files.
4. **Redis TLS**:
   - Outside development/test, the Redis state fabric now requires `rediss://` or `storage.redis_tls.enabled: true` with a TLS 1.2+ connection. `redis_tls.ca_file`, `cert_file`, `key_file`, and `server_name` support private CAs and mTLS.
   - A temporary audited opt-out is available via `storage.allow_insecure_redis_tls: true` (`GATEWAY_STORAGE_ALLOW_INSECURE_REDIS_TLS`), but it is intended only for staged migration.
   - The built-in `localhost:6379` default no longer causes a silent plaintext Redis connection in non-development deployments.
5. **Opt-out startup migrations and checksum drift detection**:
   - `storage.auto_migrate` defaults to `true` in development/test and **`false` in every other environment**; override with `GATEWAY_STORAGE_AUTO_MIGRATE`. The `-skip-migrations` flag also disables startup migrations.
   - Production should run the dedicated subcommand before rollout: `gateway migrate` (add `--dry-run` to verify checksums and pending migrations without applying them).
   - `schema_migrations` now records a SHA-256 checksum for each applied `*.up.sql` file. Existing rows are backfilled once; any later divergence fails fast with `migration drift detected`. No numbered migration is required because the column is added idempotently by migrator bootstrap logic.
6. **`auth.default_virtual_key` hardening**:
   - When configured outside development/test, `auth.default_virtual_key` must be at least 32 high-entropy characters and must not be a placeholder or low-entropy value. `master_admin_key`, `master_encryption_key`, `session_secret`, and `default_virtual_key` must all be pairwise distinct.
   - Bootstrapped `vk_default` now receives least-privilege `RoleDeveloper` and `KeyTypeLLMAPI` (previously `RoleOrgAdmin`). Existing `vk_default` rows are not rewritten; rotate or delete them if a narrower role is required.

---

## 8. Single-Value JSON & Truthful Routing Errors

1. **Exactly one JSON value per request**:
   - All single-value JSON endpoints now reject trailing top-level values (for example `{"a":1}{"b":2}`) with HTTP `400 Bad Request`, regardless of `server.admin_strict_json` mode (`off`, `warn`, or `enforce`). Previously some admin and data-plane paths silently ignored the extra value.
   - Oversized request bodies on admin JSON routes now consistently return HTTP `413 Request Entity Too Large`.
2. **Routing infrastructure failures are no longer hidden as `404`**:
   - A genuinely unknown model still returns HTTP `404 model_not_found`.
   - Database or storage outages during model-group resolution now return HTTP `503` (`routing_backend_unavailable`) instead of a misleading `404`, so dashboards and retry policies can distinguish configuration errors from backend unavailability.
3. **Startup and dynamic provisioning are atomic**:
   - Bootstrap seed failures now fail startup instead of continuing with partial configuration.
   - Dynamic `provider/model` provisioning persists the catalogue entry, tenant model group, and deployment in one transaction, so concurrent requests converge on a single `-auto` deployment.

---

## 9. Bounded Admin Pagination & Contract Parity

1. **Bounded list responses**:
   - Admin list endpoints and `GET /v1/files` now accept `limit` and `offset` query parameters. When `limit` is omitted the default page size is `100`; values above `1000` are clamped to `1000`.
   - A non-positive or non-numeric `limit`, or a negative or non-numeric `offset`, returns HTTP `400 invalid_pagination` instead of executing an unbounded query.
   - Responses include `data` plus `total`, `limit`, and `offset` metadata. Clients that previously assumed a full collection in one response must page through results.
2. **PostgreSQL scan bounds**:
   - List queries now apply a hard server-side row cap so an omitted page size can never scan an entire tenant table. The storage projections remain unchanged; only the number of rows returned per page is bounded.
3. **Tri-state allowlists on the SDK wire**:
   - `pkg/gateway` create requests now omit neither empty allowlists nor nil allowlists: `[]string{}` always encodes as `[]` (Deny All), while `nil` encodes as `null` (Inherit). This closes a `json:",omitempty"` drift that previously turned Deny All into Inherit.
4. **Newly documented contract surface**:
   - `GET /v1/goroute/mcp/registry` is now part of `docs/openapi/gateway.openapi.yaml`, and `POST /v1/self/keys/{keyID}/rotate` documents its optional `grace_period_sec` / `grace_period_seconds` request body.
5. **Fail-fast capability checks**:
   - Starting with `rate_limit.quota_recovery_mode: all` now requires durable quota-recovery and budget-reset-epoch storage. Enabling the audit SIEM webhook requires a repository that can bound the durable outbox. Startup fails with an explicit error instead of silently degrading the feature.
