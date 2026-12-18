# Security Policy

The GoRoute team takes the security of GoRoute AI Gateway seriously. We appreciate the efforts of security researchers and community members who help keep our project and its users safe.

---

## Supported Versions

Only the latest minor release branch (`0.7.x`) receives active security updates and vulnerability patches.

| Version | Supported          | Status         |
| :------ | :----------------- | :------------- |
| `0.7.x` | :white_check_mark: | Active Support |
| `0.6.x` | :x:                | End of Life (upgrade to `0.7.x`) |
| `0.5.x` | :x:                | End of Life (upgrade to `0.7.x`) |
| `0.4.x` | :x:                | End of Life (upgrade to `0.7.x`) |
| `0.3.x` | :x:                | End of Life (upgrade to `0.7.x`) |
| `0.2.x` | :x:                | End of Life (upgrade to `0.7.x`) |
| `0.1.x` | :x:                | End of Life (upgrade to `0.7.x`) |

---

## Reporting a Vulnerability

If you discover a potential security vulnerability in GoRoute AI Gateway, **please do not disclose it publicly in GitHub issues, discussions, or social media**.

Instead, report it privately through one of the following channels:

1. **GitHub Private Vulnerability Reporting**: Navigate to the [Security Advisories](https://github.com/goroute-ai/ai-gateway-go/security/advisories) tab of this repository and click **"Report a vulnerability"**.
2. **Email**: Send details to **`security@goroute.ai`** with the subject line `[SECURITY VULNERABILITY] <Brief Description>`.

### What to Include in Your Report

To help us triage and resolve the issue quickly, please include:
- A clear description of the vulnerability and its potential impact.
- Step-by-step instructions or a Minimal Reproducible Example (curl command, script, or configuration).
- The affected component (e.g., SSRF firewall, media fetcher, auth vault, FinOps spend worker, MCP/A2A transport, Web UI).
- Any proposed remediations or patches if you have developed one.

---

## Response & Disclosure Process

1. **Acknowledgment**: We will acknowledge receipt of your vulnerability report within **48 business hours**.
2. **Investigation & Assessment**: Our engineering team will assess severity, verify exploitability, and determine affected versions.
3. **Patch Development**: We will prepare and test an emergency patch cleanly against the supported release branch.
4. **Coordinated Release**: We adhere to standard 90-day coordinated vulnerability disclosure guidelines. A patched release (e.g., `v0.7.1`) will be published alongside an official GitHub Security Advisory crediting the finder.

---

## Verifying Releases

- **Binary & Bundle Checksums**: Published releases include `checksums.txt` on [GitHub Releases](https://github.com/goroute-ai/ai-gateway-go/releases). Verify downloaded archives (`tar.gz`, `zip`, Helm `.tgz`, Kubernetes manifests) with `sha256sum -c checksums.txt` (or `shasum -a 256 -c checksums.txt` on macOS).
- **Container Images**: When published, multi-architecture (`linux/amd64`, `linux/arm64`) non-root Distroless images are pushed to GitHub Container Registry (`ghcr.io/goroute-ai/ai-gateway-go`) and Docker Hub (`docker.io/qaadir/ai-gateway`) with Sigstore Cosign keyless signatures.

---

## Core Security Architecture & Invariants

When contributing security fixes or reviewing code, please observe GoRoute's core security invariants (see the [Security & Identity Hub](./docs/hubs/security-and-identity.md) for architecture details):

- **Egress SSRF, BaseURL & Media Isolation**: All outbound HTTP/HTTPS calls to upstream provider endpoints, webhooks, OTLP exporters, OIDC issuers, and guardrail services pass through `internal/security/network` with connect-time IP pinning, `ValidateResolvedIP` DNS rebinding defense (blocking non-loopback domains from resolving to loopback even when `allow_loopback_http` is enabled), RFC 1918 private network blocking, IPv6 transition/NAT64/6to4/Teredo/IPv4-compatible embedded-IPv4 metadata extraction (`security.network.outbound_ssrf.nat64_prefixes`), and cloud metadata (`169.254.169.254`, `fd00:ec2::254`) blocking. Non-interactive server-to-server clients (Audit SIEM, key rotation/expiry/lifecycle webhooks, external authorizer, OAuth2 introspection/exchange, OIDC back-channel, guardrail drivers, soft budget notifier, Vault JWT JWKS, and A2A outbox) use `network.NewNoRedirectHTTPClient` (`http.ErrUseLastResponse`), while general clients strip 11 sensitive headers on cross-origin redirects in `WrapCheckRedirect`. Admin URL mutations across credentials, MCP servers (including post-mutation non-`stdio` transport checks), A2A agents/push configs, and guardrail `config`/`secrets` enforce `ValidateURL` + `authorizeCustomBaseURL` (requiring `platform_admin` whenever `AllowPrivateNetworks`, `AllowedPrivateCIDRs`, `AllowLoopbackHTTP`, or `AllowInsecureHTTP` is enabled). Remote media fetches run behind an isolated HTTPS-only public `mediaPolicy` (`AllowPrivateNetworks: false`, propagating operator `BlockedIPs` with `15s`/`10s` timeouts and no embedded URL userinfo). For local Ollama deployments, keyless authentication is scoped exclusively to `provider == "ollama"` and caller-supplied `keep_alive` extra parameters are stripped to prevent GPU VRAM eviction.
- **Dual-Boundary Auth, RBAC, Hardened Defaults & Fail-Closed Gates**: `config.Default()` contains zero hardcoded `master_admin_key`, `master_encryption_key`, or `postgres_dsn` values, retired default keys are rejected across all environments, `security.vault.allow_legacy_aad_fallback` and `discovery.auto_approve` default to `false`, and non-development environments enforce secret entropy/distinctness, verified PostgreSQL TLS, storage and dedicated cache Redis TLS, global `HostAllowlistMiddleware` (`server.allowed_hosts`), and fail-closed CLI login origins. Client applications use SHA-256 hashed Virtual Keys (`sk-gw-...`) synced across replicas via the durable transactional auth invalidation log (`0049`, `gw:auth:key:v3:<cache_epoch>:<hash>`) or inbound JWT/OIDC tokens, while upstream provider credentials remain isolated inside the AAD-bound AES-256-GCM encrypted vault. Browser OIDC SSO binds login state to an `HttpOnly; SameSite=Lax` cookie (`goroute_sso_state`) verified in constant time on callback. Control-plane routes enforce scoped RBAC roles (`platform_admin`, `org_admin`, `org_viewer`, `team_admin`, `service_account`), disable master-key data-plane fallback by default, fail closed on storage/team lookup errors and Redis quota outages, and reject query-parameter credentials on non-WebSocket HTTP routes.
- **HTTP Security Headers & Role-Aware Web UI Isolation**: `SecurityHeadersMiddleware` in `internal/server/security_headers.go` enforces `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Permissions-Policy`, `Cache-Control: no-store` on `/admin/v1/*`, `/auth/*`, `/v1/self/*`, and `/v1/key/info`, optional HSTS, strict Content Security Policy (`default-src 'self'; script-src 'self'; frame-ancestors 'none'` on `/ui/*` and `/admin/v1/*`; `default-src 'none'` on non-UI endpoints), and safe-by-default CORS. The embedded React Operator UI keeps admin and virtual keys exclusively in React state (`AuthContext`), keys React Query caches by monotonic `sessionVersion` (never raw keys), validates RP-Initiated Logout redirect URLs as `http:`/`https:`, gates all 15 views fail-closed via `usePermissions()`, and clears cached queries on lock.
- **MCP, A2A, Cache & Guardrail Isolation**: Multi-tenant tri-state allowlists (`AllowedMCPServers`, `AllowedA2AAgents` preserving `null` *inherit* vs `[]` *deny all*) isolate tool and agent access. MCP enforces fail-closed `AuthResolver.ResolveStrategy` on vault/config errors, AAD-bound Vault AES-256-GCM at-rest encryption for `mcp_servers.static_headers` (with atomic KEK rotation), HKDF-SHA256 derivation for MCP cache HMAC keys (`goroute/mcp-cache-hmac/v1`), same-origin 2024 SSE endpoint checks, canonical absolute-path `stdio` execution with scrubbed environments, `..`/userinfo-safe JWT audience checks, precision-preserving `json.Number` scalar-leaf DLP across strings and unquoted JSON numbers with `guardrail.triggered` audit logging and HTTP guardrail headers, and AEAD MRTR anti-replay (Redis + in-memory fallback). A2A enforces `is_public: true` opt-in for unauthenticated `/.well-known/agent-card.json` discovery (`0045`), `RFC 8785` JCS + `RFC 7515` JWS card signing bound to canonical `server.public_base_url`, and strict `task.AgentID == agent.ID` cross-agent task ownership isolation across Router, SSE Streams, gRPC (TLS-enforced in non-dev), and OpenAI Bridge. Guardrails enforce canonical action severity precedence (`block > redact > audit`), disable runtime `os.environ/` expansion in DB-persisted configs, recursively reject/redact cleartext secrets in `config`, assign server-generated `gr_*` IDs, bound `blocked_keywords` and stream holdback (`2048 B`), fail closed on ambiguous `generic_http`/`openai_moderation` responses and removed `prompt_injection_action: "redact"`, and bound regex complexity/caching with uncached dry-run simulation. Semantic response caching skips tool-bearing requests, clamps `X-Gateway-Cache-Similarity` to the configured floor, and binds `OrgID`, `TeamID`, `ProjectID`, `UserID`, `VirtualKeyID`, and `allowedModelScope`, while `/v1/realtime` bounds session history (`256` items / `4 MiB`) and routing tags (`64`).
- **Readiness Probe Sanitization**: Unauthenticated `GET /readyz` responses return static `503` bodies (`{"status":"unready","code":"storage_unavailable","error":"storage_unavailable"}` or `redis_unavailable`) and never include storage/Redis driver text, hostnames, ports, usernames, DSNs, or credentials. Scrubbed diagnostics are emitted to the server log via `redaction.ScrubString`.
- **FinOps Integer Accounting & Secret Hygiene**: Token and cost ledgers use exact 64-bit integer micro-dollars (`$1 = 1,000,000 µ$`) with idempotent atomic reservations to prevent floating-point drift or oversubscription. Canonical `internal/redaction` scrubs secrets, Redis/DB URL credentials, and PII across logs, GenAI spans, pre-logger startup errors, HTTP 500 responses, and `/admin/v1/config`, while repository hygiene is continuously checked with PR `Semgrep OSS` SAST (`go`, `typescript`, and custom `.semgrep.yml` SSRF/FinOps/UI rules), `.gitleaks.toml` (`gitleaks detect --no-git` + full-history `gitleaks git`), `govulncheck`, narrow `file:rule` `gosec` (`.gosec-baseline`), `npm audit`, Trivy container scanning, GitHub Push Protection, and SHA-pinned GitHub Actions.
- **Historical Secret-Scan Fixture (`2d596687`)**: Commit `2d596687` contains synthetic, non-functional credential fixtures used by secret-scanning regression tests; it is not a live credential. The finding is documented here rather than rewritten out of published git history. New test fixtures must be generated dynamically so they do not trip gitleaks.
