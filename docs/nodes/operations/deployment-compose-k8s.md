---
id: operations-deployment-compose-k8s
title: Production Deployment (Docker Compose, Helm & Kubernetes)
kind: operation
hub: operations
summary: Distroless OCI image builds, TLS production Compose, hardened Helm chart with pre-install migration Job, PDB, destination-scoped NetworkPolicy, raw K8s manifests, and release workflow safety.
code_paths:
  - deployments/Dockerfile
  - deployments/docker-compose.prod.yml
  - deployments/helm/goroute/Chart.yaml
  - deployments/helm/goroute/values.yaml
  - deployments/k8s/gateway-deployment.yaml
  - deployments/k8s/kustomization.yaml
  - .github/workflows/release.yml
tests:
  - tests/release/helm_security_test.sh
  - tests/release/release_gate_test.sh
depends_on:
  - operations-configuration-overview
  - finops-postgres-schema
related:
  - operations-quickstart
  - operations-postgresql-tuning
  - operations-verification-chaos-dr
  - operations-upgrading
rules:
  - AGENTS.md
  - .agents/rules/20-security-and-auth.md
skills:
  - goroute-verification-gate
source_of_truth:
  - deployments/helm/goroute/values.yaml
  - deployments/docker-compose.prod.yml
  - deployments/k8s/gateway-deployment.yaml
---

# Production Deployment (Docker Compose, Helm & Kubernetes)

GoRoute ships digest-pinned distroless container builds (`deployments/Dockerfile` using `GOTOOLCHAIN=local` and `CGO_ENABLED=0` with root `.dockerignore` retaining `internal/ui/dist/`), a TLS-hardened Docker Compose stack, a Pod-Security-Restricted Helm chart, and raw Kustomize manifests.

## Production Docker Compose (`deployments/docker-compose.prod.yml`)

- Runs PostgreSQL 16 and Redis 8 over TLS on an internal-only network (`POSTGRES_TLS_CERT_FILE`, `POSTGRES_TLS_KEY_FILE`, `POSTGRES_SSLROOTCERT`; `REDIS_PASSWORD` loaded from a `0600` tmpfs file instead of container argv).
- Hardens `gateway-migrate` and `ai-gateway` with `user: "65532:65532"`, `read_only: true`, `cap_drop: ["ALL"]`, `no-new-privileges:true`, and mounts persistent storage at `/var/lib/goroute/files`.
- Validate Compose and Helm production config parity locally with `make release-gate-test`.

## Helm Chart (`deployments/helm/goroute`) & Raw K8s (`deployments/k8s/`)

- **Pod Security (Restricted):** `runAsNonRoot: true`, non-zero UID/GID, `seccompProfile.type: RuntimeDefault`, `automountServiceAccountToken: false`, `allowPrivilegeEscalation: false`, `readOnlyRootFilesystem: true`, `capabilities.drop: ["ALL"]`.
- **Pre-Install / Pre-Upgrade Migration Job:** Runs `gateway migrate -config /etc/goroute/config.yaml` while keeping `storage.auto_migrate: false` on serving pods. Because the hook references `goroute.secretName`, fresh installs with `migration.enabled: true` require a pre-provisioned Secret (`secrets.existingSecret` + `secrets.create: false`).
- **HA & Shared Files:** Ships `PodDisruptionBudget`, graceful `server.drain_delay`, and `filesStorage.enabled: true` (`ReadWriteMany` PVC) when multi-replica `/v1/files` or `/v1/batches` are enabled.
- **Destination-Scoped `NetworkPolicy` (`networkPolicy.enabled: true`):** Allows DNS, PostgreSQL (`5432`), Redis (`6379`), and public HTTPS (`443`, excluding `169.254.169.254/32`, RFC 1918, loopback, and IPv6 ULA/link-local). Optional `egressPorts.oidc` and `egressPorts.otel` default to `0` (closed); open them explicitly with scoped `podSelector` / `namespaceSelector` / `ipBlock` rules for in-cluster IdPs or OTel Collectors.
- **Raw Manifests (`deployments/k8s/`):** Targets the `goroute` namespace with restricted pod security, Secret-backed `POSTGRES_PASSWORD`/`GATEWAY_REDIS_PASS`, and required `postgres-tls` and `redis-tls` secrets.

## Release Workflow & Fail-Closed Installer Safety

- **Single Entrypoint (`.github/workflows/release.yml`):** Verifies the exact tag ref once through `ci.yml` before packaging assets (`publish-release`) and delegating multi-arch container publishing + Cosign keyless signing (`docker-publish.yml`) inside the protected `release` GitHub Environment. Manual `workflow_dispatch` defaults to `publish: false` (dry-run).
- **Fail-Closed `install.sh`:** Never falls back to a hardcoded version on GitHub API failure (pass `VERSION=<tag> sh install.sh`), enforces exact SHA-256 `checksums.txt` verification, and supports optional `VERIFY_ATTESTATION=1` (`gh attestation verify`).

## Neighbors

- **Depends on:** [Configuration Overview](./configuration-overview.md), [PostgreSQL Schema](../finops/postgres-schema.md)
- **Related:** [Quickstart](./quickstart.md), [PostgreSQL Tuning](./postgresql-tuning.md), [Verification, Chaos & DR](./verification-chaos-dr.md), [Upgrading](./upgrading.md)
