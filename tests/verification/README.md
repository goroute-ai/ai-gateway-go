# GoRoute Verification & Resilience Suite

End-to-end verification harness for GoRoute AI Gateway (see [Verification, Chaos & DR](../../docs/nodes/operations/verification-chaos-dr.md) and [Testing Tiers](../../docs/nodes/operations/testing-tiers.md)). It extends the unit, E2E,
and production Docker suites with live multi-provider contract and modality tests,
FinOps reconciliation, response cache correctness, k6 load/soak profiles,
dependency chaos, mid-stream crash and outbox resilience, disaster-recovery (DR)
failover drills, Prometheus alert rule and SLO burn-rate verification, Kubernetes
`kind`/Helm rollout testing, and Dockerized live Ollama observability.

## Prerequisites & Credential Safety

- Docker Engine with Compose v2 (`docker compose`).
- Go `1.26+` and `jq` for report extraction.
- Optional tools for specialized phases: `gitleaks`, `semgrep` (or Docker via
  `scripts/security-tools.env`), `govulncheck`, `trivy` (or `VERIFY_TRIVY_DOCKER=1`),
  `helm`, `kubectl`, `kind`, and `kubeconform`.
- Live provider credentials belong only in `tests/verification/.env.local` (mode
  `600`). It is ignored by `.gitignore` (`.env.*`); `run_verification.sh` refuses
  to load it if it is not gitignored.
- All Docker phases use isolated Compose projects (`goroute-verification`,
  `goroute-dr-*`, `obs-prod-test`) and tear down containers and ephemeral
  certificates automatically on exit.
- Rotate or revoke temporary credentials and remove `.env.local` after live runs.

## Quick Start

```bash
cp tests/verification/env.example tests/verification/.env.local
chmod 600 tests/verification/.env.local
# Populate provider API keys in tests/verification/.env.local

bash tests/verification/run_verification.sh baseline
bash tests/verification/run_verification.sh preflight
bash tests/verification/run_verification.sh functional
bash tests/verification/run_verification.sh matrix
bash tests/verification/run_verification.sh load
bash tests/verification/run_verification.sh chaos
bash tests/verification/run_verification.sh dr
bash tests/verification/run_verification.sh slo
bash tests/verification/run_verification.sh k8s
bash tests/verification/run_verification.sh ollama
```

Or via `make`:

```bash
make test-verify             # baseline static, build, Trivy, and Helm lint checks
make test-verify-live        # live credential preflight + functional & matrix suites
make test-verify-functional  # live providers, FinOps, cache, streaming faults, SQL & log scans
make test-verify-matrix      # live structured output, reasoning, vision, embeddings & native routes
make test-verify-load        # k6 smoke, load, streaming, spike, and payload scenarios
make test-verify-chaos       # Redis/PG/pod/upstream chaos + mid-stream SIGKILL & outbox tests
make test-verify-dr          # Redis Cluster/Sentinel, PG dump+standby failover, rolling upgrade
make test-verify-slo         # promtool alert rule validation + live 99.9% SLO burn-rate drill
make test-verify-k8s         # Helm security, kubeconform -strict, and kind cluster rollout/rollback
make test-verify-ollama      # Dockerized live Ollama (qwen2.5:0.5b + all-minilm) + Gemini OTLP
make test-verify-full        # baseline + preflight + functional + load + chaos
```

## Phases

| Phase | Coverage | Key Artifacts |
| --- | --- | --- |
| `baseline` | Tier 0 verification script, catalogue integrity, `gitleaks`, `semgrep` (native or Docker), `govulncheck`, distroless image build, Trivy scan (`VERIFY_TRIVY_DOCKER=1` for Docker fallback), and `helm lint` | `run.log`, `tier0.log`, `semgrep.log`, `trivy.log`, `helm-lint.log` |
| `preflight` | Direct upstream credential checks across configured providers (fails fast unless `VERIFY_CONTINUE_ON_PREFLIGHT_FAIL=1`) | `live-preflight.log` |
| `functional` | Starts the 2-replica TLS production Docker stack and runs live provider contracts, the extended modality matrix, streaming fault handling, FinOps reconciliation, cache isolation/invalidation, SQL orphan audit, and container log secret scan | `functional.log`, `sql-assert-no-orphans.log`, `secret-log-scan.log`, `container-logs/` |
| `matrix` | Standalone execution of the extended 5-provider live modality matrix (`response_format`, reasoning/thinking tokens, inline vision images, embeddings `modality='embedding'`, and native `/v1/responses`, `/v1/messages`, `count_tokens`, `/v1/tokenize` routes) | `live-matrix.log`, `sql-assert-no-orphans.log`, `secret-log-scan.log` |
| `load` | Seeds a mock-upstream fixture and runs k6 `smoke`, `load`, `streaming`, `spike`, and `payload` scenarios with p95/p99/RPS summaries (`VERIFY_K6_SCENARIOS=...` to filter; `VERIFY_INCLUDE_SOAK=1` to include `soak`) | `k6-*-summary.json`, `load-fixture.json` |
| `chaos` | Redis restart, PostgreSQL pause, single-replica `SIGKILL`, deterministic upstream faults, live mid-stream `SIGKILL` recovery, spend outbox backpressure (`503`), corrupt outbox poison dead-letter quarantine, and SQL orphan audit | `chaos-*.log`, `chaos-crash-outbox.log`, `sql-assert-no-orphans.log` |
| `dr` | 6-node Redis 8 Cluster master failover, Redis 8 Sentinel failover, PostgreSQL 16 `pg_dump`/`pg_restore` parity and streaming standby promotion, and zero-downtime rolling binary upgrade and rollback (`dr-v1 -> dr-v2 -> dr-v1`) | `dr-redis_cluster.log`, `dr-redis_sentinel.log`, `dr-pg_failover_and_backup.log`, `dr-rolling_upgrade.log` |
| `slo` | Validates `deployments/monitoring/prometheus-alerts.yaml` with `promtool check rules` and `promtool test rules` (`slo/alert_rules_test.yaml`), then runs a live 99.9% SLO burn-rate drill | `slo-alerts.log` |
| `k8s` | Runs `tests/release/helm_security_test.sh`, `kubeconform -strict`, and a live `kind` cluster Helm install (pre-install migration Job, 2 replicas, PDB, NetworkPolicy), `kubectl rollout restart`, `helm upgrade`, and `helm rollback` under continuous in-cluster traffic | `k8s-kind-rollout.log` |
| `ollama` | Starts a Dockerized `ollama/ollama:latest` container (`qwen2.5:0.5b` + `all-minilm:latest`) and executes `make test-obs-prod-docker` with `OBS_LIVE_OLLAMA_BASE_URL` so Suites `O0`–`O9` and `O6b` run without skips | `obs-live-ollama.log` |
| `all` | Runs `baseline`, `preflight`, `functional`, `load`, and `chaos` (reusing the Docker stack across functional/load/chaos) and writes `summary.md` | `reports/<UTC>/summary.md`, `reports/<UTC>/run.log` |

## Live Provider Contracts & Modalities

Go tests under `tests/prod-docker/` gated by `//go:build proddocker && verification`
create isolated per-provider organizations, credentials, model groups, deployments,
and virtual keys:

- `TestVerification_LiveProviderPreflight`: validates upstream credentials directly.
  Set `VERIFY_REQUIRE_ALL_LIVE=1` to require all five providers.
- `TestVerification_LiveProviderContract`: verifies non-streaming chat, SSE streaming
  with `[DONE]`, tool-call invocation, and durable `spend_logs` settlement.
- `TestVerification_LiveProviderModalityMatrix`: verifies `response_format`
  (`json_object`/`json_schema` and invalid `400`), reasoning/thinking tokens and
  temperature suppression, inline base64 PNG vision (and text-only `400`),
  single/batch embeddings with `spend_logs.modality='embedding'`, and native
  `/v1/responses`, `/v1/messages`, `count_tokens`, and `/v1/tokenize` endpoints.

## FinOps, Cache & Crash-Point Assertions

- `TestVerification_FinOpsSpendReconciliation`: verifies exact micro-dollar
  settlement (`600` micro-dollars sync + `60` micro-dollars streaming = `660`
  micro-dollars) against deterministic mock usage.
- `TestVerification_ResponseCacheIsolationAndInvalidation`: verifies `MISS -> HIT`,
  zero-cost hits (`cost_micros=0`), per-virtual-key isolation, generation-parameter
  isolation, and cross-replica admin invalidation.
- `TestVerification_MidStreamCrashAndOutboxResilience`: verifies mid-stream replica
  `SIGKILL` recovery (`stream_accounting_sessions`), fail-closed `503` spend outbox
  backpressure, and dead-letter quarantine of corrupt poison rows without blocking
  healthy spend delivery.

## Reports & Extending Providers

- Each run writes timestamped artifacts under `tests/verification/reports/<UTC>/`
  and updates `tests/verification/reports/latest` (gitignored).
- To add or update live providers/models, edit `liveProviders()` in
  `tests/prod-docker/verification_live_providers_test.go` and keep pricing aligned
  with `global_models` and `model_pricing_history`.
