---
id: security-ssrf-and-redaction
title: Outbound SSRF Protection, Canonical Redaction & HTTP Security Headers
kind: architecture
hub: security-and-identity
summary: Centralized connect-time IP-pinning SSRF transport, IPv6/NAT64 protection, BaseURL and public media isolation, canonical internal/redaction scrubber, and CSP/HSTS/Host allowlist middleware.
code_paths:
  - internal/security/network/config.go
  - internal/security/network/policy.go
  - internal/security/network/resolver.go
  - internal/security/network/client.go
  - internal/security/network/ambient_iam.go
  - internal/adapter/base_url.go
  - internal/adapter/media.go
  - internal/redaction/redaction.go
  - internal/logger/scrub.go
  - internal/server/security_headers.go
  - internal/server/audit_redaction.go
tests:
  - internal/security/network/network_test.go
  - internal/security/network/ipv6_nat64_policy_test.go
  - internal/security/network/redirect_and_dns_security_test.go
  - internal/security/network/loopback_targets_test.go
  - internal/redaction/redaction_test.go
  - internal/server/security_headers_test.go
  - internal/server/audit_redaction_test.go
depends_on:
  - platform-system-topology
related:
  - security-upstream-auth
  - security-guardrails
  - routing-providers-matrix
  - operations-telemetry-otlp
rules:
  - .agents/rules/00-core-invariants.md
  - .agents/rules/20-security-and-auth.md
skills:
  - goroute-navigate
  - goroute-go-review
source_of_truth:
  - internal/security/network/policy.go
  - internal/redaction/redaction.go
  - internal/server/security_headers.go
---

# Outbound SSRF Protection, Canonical Redaction & HTTP Security Headers

Every outbound HTTP/HTTPS call in GoRoute (LLM providers, webhooks, OTLP telemetry, SIEM, OIDC/JWKS, MCP, A2A, external guardrails, remote media) routes through `internal/security/network`. Using `http.DefaultClient` is forbidden.

## Outbound Network Policy & IP Pinning (`internal/security/network/`)

- **Connect-Time DNS & IP Pinning (`resolver.go`, `client.go`):** Resolves hostnames at dial time and dials the verified literal IP directly, preventing DNS rebinding TOCTOU attacks.
- **Default Blocked Targets (`policy.go`):**
  - Cloud metadata IPs (`169.254.169.254`, `fd00:ec2::254`, `169.254.170.2`, `169.254.170.23`, `100.100.100.200`) — unconditionally blocked unless explicit `NewAmbientIAMPolicy` opt-in.
  - Private/local CIDRs (`127.0.0.0/8`, `::1/128`, RFC 1918, link-local, ULA, CGNAT `100.64.0.0/10`, `0.0.0.0/8`, `100::/64`).
  - IPv6 transition/NAT64 ranges (`::/96`, `::ffff:0:0:0/96`, `64:ff9b::/96`, `64:ff9b:1::/48`, `2002::/16`, `2001::/32`, plus configurable custom NAT64 prefixes).
- **Protocol & Redirect Hardening:** Rejects embedded URL userinfo (`ErrURLUserinfoBlocked`), non-HTTPS schemes by default (`ErrInsecureHTTPBlocked`), cross-origin redirects on non-GET/HEAD requests (`ErrCrossOriginRedirectBlocked`), and excessive redirects (`MaxRedirects`), re-validating every redirect hop. Supports scoped `allowed_loopback_targets` (e.g., local Ollama) and validated `egress_proxy_url`.
- **Pre-Dispatch Policy Classification:** `IsPreDispatchPolicyError` lets the router mark SSRF rejections as `DefinitelyNotAccepted` without retrying unsafe hosts.

## BaseURL & Untrusted Public Media Isolation (`internal/adapter/`)

- **`ValidateAndResolveBaseURL` (`base_url.go`):** Rejects control chars, backslashes, trailing-dot hostnames, userinfo, query/fragments, and `..` path traversal; enforces active `network.Policy` (defaulting to strict public HTTPS when `nil`).
- **`DefaultPublicMediaPolicy` & `ValidateAndSanitizeMediaURL` (`media.go`):** Fetches untrusted user-supplied media URLs (vision/audio) strictly over public HTTPS port `443` with private networks and metadata IPs unconditionally blocked—even when LLM provider routing allows private networks (e.g., internal Ollama/vLLM).

## Canonical Redaction (`internal/redaction/`, `internal/logger/`, `internal/server/`)

- `redaction.ScrubSecrets` / `ScrubString` masks Bearer/Basic headers, `sk-gw-*`/`sk-*`/`gsk_*`/`AIza*`/`AKIA*`/`gh*`/`xox*` keys, PEM private keys, JWTs (`[REDACTED_JWT]`), URL userinfo (`[REDACTED_URL]`), query secrets, emails (`[REDACTED_EMAIL]`), and SSNs (`[REDACTED_SSN]`).
- Shared across structured logs (`internal/logger/scrub.go`), OTLP guardrail spans, `audit_logs` before/after diffs (`internal/server/audit_redaction.go`), and declarative `redact:"secret|url|omit"` config sanitization (`internal/controlplane/config_sanitizer.go`).

## Inbound Security Headers & Host Allowlist (`internal/server/security_headers.go`)

- **`HostAllowlistMiddleware`:** Enforces `server.allowed_hosts` globally (exempting `/healthz` and `/readyz` pod probes), rejecting malformed `Host` headers (`400 invalid_host`) and unlisted hosts (`403 untrusted_host`).
- **`SecurityHeadersMiddleware`:** Sets `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Permissions-Policy: geolocation=(), microphone=(), camera=()`, optional `Strict-Transport-Security`, strict UI/Admin CSP (`ui.ContentSecurityPolicy`, zero `'unsafe-inline'`), and `default-src 'none'; frame-ancestors 'none'` on API routes.

## Neighbors

- **Depends on:** [System Topology](../platform/system-topology.md)
- **Related:** [Upstream Auth](./upstream-auth.md), [Guardrails](./guardrails.md), [Providers Matrix](../routing/providers-matrix.md), [Telemetry (OTLP/HTTP)](../operations/telemetry-otlp.md)
