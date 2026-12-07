---
id: security-vault-and-kek-rotation
title: AES-256-GCM Vault, Multi-Replica KEK Rotation & Key Grace Windows
kind: architecture
hub: security-and-identity
summary: 2-tier AES-256-GCM envelope encryption with AAD binding, rolling KEKs, atomic multi-replica KEK staging/rotation, HKDF HMAC derivation, and virtual key grace-period rotation.
code_paths:
  - internal/auth/vault/vault.go
  - internal/auth/vault/kek_coordinator.go
  - internal/auth/rotation/rotation.go
  - internal/auth/rotation/webhook.go
  - internal/auth/rotation/expiry_alerts.go
  - internal/controlplane/kek_rotation.go
  - internal/mcp/cache.go
  - internal/domain/kek_state.go
tests:
  - internal/auth/vault/vault_crypto_and_kek_test.go
  - internal/auth/vault/kek_coordinator_test.go
  - internal/auth/rotation/rotation_test.go
  - internal/server/kek_rotation_safety_test.go
  - internal/server/key_rotation_delivery_test.go
  - internal/mcp/cache_key_derivation_test.go
depends_on:
  - platform-system-topology
related:
  - security-oidc-and-sessions
  - security-upstream-auth
  - finops-postgres-schema
  - operations-upgrading
rules:
  - .agents/rules/00-core-invariants.md
  - .agents/rules/20-security-and-auth.md
skills:
  - goroute-navigate
  - goroute-go-review
source_of_truth:
  - internal/auth/vault/vault.go
  - internal/auth/vault/kek_coordinator.go
  - internal/controlplane/kek_rotation.go
---

# AES-256-GCM Vault, Multi-Replica KEK Rotation & Key Grace Windows

GoRoute protects stored secrets (upstream provider keys, guardrail secrets, OIDC `id_token_hint`, and `mcp_servers.static_headers`) using 2-tier AES-256-GCM envelope encryption with explicit Additional Authenticated Data (AAD).

## 2-Tier AES-256-GCM Envelope Encryption (`internal/auth/vault/vault.go`)

1. **Per-Record DEK:** Generates a fresh 256-bit Data Encryption Key (DEK) and 12-byte `DataNonce` via `crypto/rand`.
2. **AAD Binding (`BuildVaultAAD`):** Binds both ciphertext and wrapped DEK to `table|column|org_id|record_id` (e.g., `provider_credentials|encrypted_api_key|<orgID>|<credID>`) so ciphertexts cannot be transplanted across tenants, tables, or records.
3. **KEK Wrapping:** Encrypts the DEK using the 256-bit Master Key Encryption Key (KEK, derived from `GATEWAY_MASTER_ENCRYPTION_KEY`: 64-hex decoded directly or SHA-256 of `>= 32`-char string) and a fresh 12-byte `DEKNonce`.
4. **Memory Hygiene & Legacy Fallback:** Plaintext DEK buffers are zeroed immediately after use (`b[i] = 0`). `allowLegacyAADFallback` defaults to `false`; decrypt failures and legacy fallbacks invoke OTLP counters (`gateway.vault.decrypt_failures`, `gateway.vault.legacy_aad_fallback`).
5. **Credential DEK Rotation (`POST /admin/v1/credentials/{id}/rotate`):** Re-encrypts one credential with a new DEK and increments `key_version` without traffic interruption.

## Atomic Multi-Replica KEK Rotation (`kek_coordinator.go`, `kek_rotation.go`)

To rotate the master KEK across horizontally scaled pods without downtime or split-brain decryption:
- **Rolling KEK Support:** `NewVaultWithPreviousKeys` accepts `auth.previous_master_encryption_keys` for decryption fallback during transitions.
- **Non-Secret Fingerprints Only:** `KEKCoordinator` publishes each replica's `PrimaryFP` and `KnownFPs` (SHA-256 fingerprints, never raw key bytes) to Redis hash `goroute:kek:heartbeats` every `2s` (`30s` TTL) and polls PostgreSQL `kek_state` every `5s`.
- **Safe 4-Step Flow (`stage -> dry-run -> rotate -> retire`):**
  1. Deploy pods with candidate KEK staged in `previous_master_encryption_keys`.
  2. Call `POST /admin/v1/security/rotate-kek?dry_run=true` (`platform_admin` only) to obtain `KEKStagingReport` (`all_staged`, `missing_replicas`).
  3. Execute `POST /admin/v1/security/rotate-kek` — blocks unless every live replica has staged the candidate fingerprint (unless `force_unstaged: true`), re-wraps all encrypted DEKs transactionally, updates `kek_state`, promotes the local KEK, and records `security.kek_rotated`.
  4. Replicas missing the authoritative active fingerprint set `IsDegraded() == true`, causing `/readyz` to return `503` so load balancers drain them cleanly.

## Domain-Separated HMAC Derivation & Virtual Key Grace Windows

- **HKDF-SHA256 & Session HMAC:** MCP cache HMAC keys derive a domain-separated 32-byte key from `MasterEncryptionKey` via `crypto/hkdf` (`internal/mcp/cache.go`) when `mcp.cache_key_secret` is unset; Control Plane session JWTs derive a 32-byte HMAC-SHA256 key via `session.DeriveSecret`.
- **Virtual Key Rotation (`internal/auth/rotation/`):** `POST /admin/v1/keys/{keyID}/rotate` and scheduled background sweeps (coordinated by Redis pod lock `gw:lock:key_rotation`, `55s` TTL, batch size `100`) keep old hashes valid in `virtual_key_deprecated_hashes` through `grace_period_seconds` (default `24h`), emitting `X-Gateway-Key-Deprecated: true` and `X-Gateway-Key-Revoke-At`. Revoking a key invalidates both primary and deprecated hashes immediately via Redis Pub/Sub.

## Neighbors

- **Depends on:** [System Topology](../platform/system-topology.md)
- **Related:** [OIDC & Sessions](./oidc-and-sessions.md), [Upstream Auth](./upstream-auth.md), [PostgreSQL Schema](../finops/postgres-schema.md), [Upgrading](../operations/upgrading.md)
