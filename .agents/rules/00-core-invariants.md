---
trigger: always_on
description: "Seven non-negotiable repository-wide invariants for GoRoute AI Gateway."
---

# GoRoute Core Invariants

1. **Pure Go (`CGO_ENABLED=0`)**: All binaries and packages must compile cleanly without Cgo on Linux, macOS, and Windows.
2. **Exact Integer Micro-Dollar Accounting**: All prices, spend, budgets, and leases use `int64` micro-dollars (`$1.00 = 1,000,000 µ$`) with integer pico-dollar intermediates in `internal/finops/`. Never use `float64` for financial math.
3. **SSRF-Protected Egress**: Route every outbound HTTP/HTTPS call (providers, webhooks, OTLP, SIEM, OIDC, media) through `internal/security/network`. Never use `http.DefaultClient`.
4. **Fail-Closed Multi-Tenant Security**: Preserve tenant isolation, RBAC boundaries, and tri-state allowlists (`nil`/`null` = Inherit vs `[]` = Deny All). Auth, RBAC, quota, and guardrail errors fail closed unless explicitly configured otherwise.
5. **Never Hand-Edit Generated Artifacts**:
   - OpenAPI DTOs (`internal/openapi/*`), MCP types (`internal/mcp/spec/*`), Knowledge Graph (`docs/graph.{json,md}`) → `make specgen`.
   - A2A protobufs (`internal/a2a/pb/*`) → `docs/specs/a2a/v1.0/generate.go`.
   - Embedded UI (`internal/ui/dist/*`) → `make ui-build`.
   - Model catalog (`internal/modelcatalog/catalog.json.gz`, 235 models) → `make catalog-sync` (`-check` to verify).
6. **Secret Hygiene**: Never log, print, or commit real/realistic secrets—even in tests (synthetic fixtures must pass `gitleaks`). Keep `config.Default()` secret-free; scrub via `internal/redaction`.
7. **Honest Verification**: Report exact commands run and any skipped live suites (Postgres, Redis, Docker, Playwright).
