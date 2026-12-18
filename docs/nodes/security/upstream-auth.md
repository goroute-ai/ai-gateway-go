---
id: security-upstream-auth
title: Upstream Authentication Strategies & Cloud IAM
kind: architecture
hub: security-and-identity
summary: Pluggable Boundary 2 upstream credential strategies (Static, OAuth2, JWT, AWS SigV4, RFC 8693 token exchange, delegation, CIMD), RFC 9207/8707 checks, DistributedTokenCache, and RDS IAM.
code_paths:
  - internal/auth/upstream/strategy.go
  - internal/auth/upstream/static.go
  - internal/auth/upstream/oauth2.go
  - internal/auth/upstream/jwt.go
  - internal/auth/upstream/sigv4.go
  - internal/auth/upstream/token_exchange.go
  - internal/auth/upstream/delegation.go
  - internal/auth/upstream/cimd.go
  - internal/auth/upstream/issuer_check.go
  - internal/auth/upstream/token_cache.go
  - internal/auth/upstream/redaction.go
  - internal/storage/rds_iam.go
tests:
  - internal/auth/upstream/upstream_test.go
  - internal/auth/upstream/enterprise_auth_test.go
  - internal/auth/upstream/token_cache_test.go
  - internal/storage/rds_iam_test.go
depends_on:
  - security-vault-and-kek-rotation
  - security-ssrf-and-redaction
related:
  - routing-providers-matrix
  - protocols-mcp-hub
  - protocols-a2a-protocol
  - finops-redis-keyspace
rules:
  - AGENTS.md
  - .agents/rules/20-security-and-auth.md
skills:
  - goroute-navigate
  - goroute-go-review
source_of_truth:
  - internal/auth/upstream/strategy.go
  - internal/auth/upstream/token_cache.go
---

# Upstream Authentication Strategies & Cloud IAM

`internal/auth/upstream` enforces Boundary 2 isolation: caller credentials (Virtual Keys, OIDC JWTs, sessions) are never blindly forwarded to upstream LLMs, MCP servers, or A2A agents unless explicitly configured via a strategy implementing `upstream.Strategy` (`Type()`, `Apply(ctx, req, authCtx)`).

## Pluggable `upstream.Strategy` Matrix

| Strategy | File | Mechanics |
| --- | --- | --- |
| `NoAuthStrategy` / `StaticStrategy` | `static.go` | Injects Vault-decrypted static API key, Bearer token, or custom header (`x-api-key`, `x-goog-api-key`, etc.); wipes plaintext buffers after header injection. |
| `OAuth2Strategy` | `oauth2.go` | OAuth 2.0 `client_credentials` token acquisition over SSRF-protected HTTP with cached refresh. |
| `JWTStrategy` | `jwt.go` | Signs short-lived upstream JWT assertions for federated backend services. |
| `SigV4Strategy` | `sigv4.go` | Pure Go stdlib (`crypto/hmac`, `crypto/sha256`, zero AWS SDK) AWS Signature Version 4 canonical request signing (`x-amz-date`, `x-amz-content-sha256`, `AWS4-HMAC-SHA256`) for AWS-hosted endpoints. |
| `TokenExchangeStrategy` | `token_exchange.go` | Executes RFC 8693 OAuth 2.0 token exchange keyed by SHA-256 subject/resource digests for narrow downstream tokens. |
| `DelegationStrategy` | `delegation.go` | Scoped identity propagation when an upstream MCP/A2A service explicitly requires delegated caller assertions. |

## OAuth Security Hardening & Distributed Caching

- **CIMD & S256 PKCE (`cimd.go`):** Generates high-entropy PKCE verifiers, derives `Base64URL(SHA-256(verifier))` challenges, and validates Client Identifier Metadata Documents over SSRF-protected transport.
- **RFC 9207 & RFC 8707 Validation (`issuer_check.go`):** Enforces exact issuer equality (`iss_response == iss_configured`) and target `resource` URI verification to prevent authorization mix-up and token replay across services.
- **`DistributedTokenCache` (`token_cache.go`):** Coalesces concurrent token refreshes via singleflight across L1 process memory and L2 Redis (`gw:upstream_token:{sha256_digest}`), refreshing ahead of expiry so multi-replica pods do not stampede upstream token endpoints.
- **Error & Header Redaction (`redaction.go`):** Strips credentials and tokens from upstream auth failure diagnostics before logging or returning errors.

## Opt-In Cloud IAM & AWS RDS IAM

- **Ambient Cloud IAM (`auth.allow_ambient_cloud_iam`, `internal/security/network/ambient_iam.go`):** Disabled by default (`false`) so cloud metadata IPs (`169.254.169.254`, `fd00:ec2::254`, ECS task metadata) remain unconditionally blocked. Only explicit opt-in allows `NewAmbientIAMPolicy` to access instance metadata for cloud credential acquisition.
- **PostgreSQL RDS IAM (`storage.rds_iam.enabled`, `internal/storage/rds_iam.go`):** Generates short-lived SigV4 RDS auth tokens dynamically on new `pgxpool` connections and during `gateway migrate` runs without static database passwords.

## Neighbors

- **Depends on:** [Vault & KEK Rotation](./vault-and-kek-rotation.md), [SSRF & Redaction](./ssrf-and-redaction.md)
- **Related:** [Providers Matrix](../routing/providers-matrix.md), [MCP Hub](../protocols/mcp-hub.md), [A2A Protocol](../protocols/a2a-protocol.md), [Redis Keyspace](../finops/redis-keyspace.md)
