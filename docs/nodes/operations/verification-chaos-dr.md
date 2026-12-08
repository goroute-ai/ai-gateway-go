---
id: operations-verification-chaos-dr
title: Tier 3 Production Docker Stacks, Chaos, Load, DR & Kubernetes Verification
kind: operation
hub: operations
summary: Multi-replica TLS Docker verification stacks (OIDC, caching, OTLP/HTTP observability), 5-provider live matrix, k6 load testing, chaos fault injection, Redis/PG DR failover, and kind Helm rollouts.
code_paths:
  - tests/verification/run_verification.sh
  - tests/verification/README.md
  - deployments/prod-test/docker-compose.prod-test.yml
  - deployments/cache-prod-test/docker-compose.cache-prod.yml
  - deployments/obs-prod-test/docker-compose.obs-prod.yml
tests:
  - tests/prod-docker/verification_crash_outbox_test.go
  - tests/prod-docker/prod_e2e_test.go
depends_on:
  - operations-testing-tiers
  - operations-deployment-compose-k8s
related:
  - operations-telemetry-otlp
  - operations-postgresql-tuning
  - security-rbac-and-capabilities
  - routing-response-caching
rules:
  - AGENTS.md
  - .agents/rules/50-testing.md
skills:
  - goroute-verification-gate
source_of_truth:
  - tests/verification/run_verification.sh
  - tests/verification/README.md
---

# Tier 3 Production Docker Stacks, Chaos, Load, DR & Kubernetes Verification

High-assurance verification suites exercise 2-replica read-only non-root distroless GoRoute containers (`GATEWAY_ENV=production`, `enable_hsts: true`, TLS 1.3 Caddy edge, TLS PostgreSQL 16, password-protected Redis 8) against realistic failure modes and external dependencies.

## Tier 3 Production-Topology Docker Stacks

| Make Target | Compose Stack | Scope Verified |
| --- | --- | --- |
| `make test-prod-docker` | `deployments/prod-test/docker-compose.prod-test.yml` | 2× replicas + live Keycloak 26 + Caddy TLS + SSRF trap. Verifies all 19 access-control capabilities (asymmetric JWT, `jwt_key_mappings`, RFC 7662, SCIM/session revocation, 7-role RBAC, `team_admin`, CSRF, `Team ∩ Project ∩ Key`, `rolling_24h`, MCP/A2A isolation, fail-closed `ExternalAuthorizer`, HMAC SIEM, CLI E2E, live KEK rotation, Keycloak RP-Initiated Logout). |
| `make test-cache-prod-docker` | `deployments/cache-prod-test/docker-compose.cache-prod.yml` | 2× replicas + primary Redis + dedicated cache Redis (`volatile-lru`). Verifies `local`, `redis`, `redis-semantic` (`HNSW` & `FLAT`) against live Gemini (`GATEWAY_TEST_GEMINI_API_KEY`), `$0` hit spend audit, `redis-cache` chaos fail-open & recovery, and container log secret scans. |
| `make test-obs-prod-docker` | `deployments/obs-prod-test/docker-compose.obs-prod.yml` | 2× replicas + real `otel/opentelemetry-collector-contrib` JSONL file exporter. Verifies Suites `O0`–`O9`: fail-closed config gates, `404` on `/metrics`, GenAI traces & pure `gateway.*` metrics, 6-adapter W3C `traceparent`, OTel Collector outage fail-open & zero recursive log storms, canonical redaction canaries, and opt-in live TLS Ollama/Gemini (`SuiteO6`). |

## Extended Verification Runner (`tests/verification/run_verification.sh`)

| Make Target | Phase | Verifies |
| --- | --- | --- |
| `make test-verify` | `baseline` | Tier 0 gate, catalog check, `gitleaks`, `semgrep`, `govulncheck`, distroless image build, Trivy scan, `helm lint`. |
| `make test-verify-live` | `preflight` + `functional` | Upstream credential preflight, 5-provider live contract & FinOps reconciliation (`30s` deployment timeout + single retry strictly on transient external `502`/`503`/`504`), cache invalidation, streaming faults, SQL orphan audit. |
| `make test-verify-matrix` | `matrix` | 5-provider modality matrix (`response_format`, reasoning tokens, vision, embeddings, `/v1/responses`, `/v1/messages`, `count_tokens`, `/v1/tokenize`). |
| `make test-verify-load` | `load` | `k6` `smoke`, `load`, `streaming`, `spike`, `payload` (+ `VERIFY_INCLUDE_SOAK=1` for soak) with p95/p99 summaries. |
| `make test-verify-chaos` | `chaos` | Redis restart, PG pause, replica `SIGKILL`, mid-stream crash recovery, spend outbox `503` backpressure, poison DLQ quarantine, SQL orphan audit. |
| `make test-verify-dr` | `dr` | 6-node Redis 8 Cluster (`--cluster-node-timeout 2000` + replica PSYNC readiness check before master kill) & Sentinel failover, PG 16 `pg_dump`/`pg_restore` & standby promotion, zero-downtime rolling upgrade/rollback. |
| `make test-verify-slo` | `slo` | `promtool check rules` & `promtool test rules` on `prometheus-alerts.yaml` + live 99.9% SLO burn-rate drill. |
| `make test-verify-k8s` | `k8s` | `helm_security_test.sh`, `kubeconform -strict`, live `kind` Helm install, migration Job, PDB, `rollout restart`, `helm upgrade` & `rollback`. |
| `make test-verify-ollama` | `ollama` | Dockerized Ollama (`qwen2.5:0.5b` + `all-minilm:latest`) + Gemini driving `make test-obs-prod-docker`. |
| `make test-verify-full` | `all` | Runs `baseline`, `preflight`, `functional`, `load`, and `chaos` sequentially. |

## Neighbors

- **Depends on:** [Testing Tiers](./testing-tiers.md), [Deployment (Compose & K8s)](./deployment-compose-k8s.md)
- **Related:** [Telemetry (OTLP/HTTP)](./telemetry-otlp.md), [PostgreSQL Tuning](./postgresql-tuning.md), [RBAC & Capabilities](../security/rbac-and-capabilities.md), [Response Caching](../routing/response-caching.md)
