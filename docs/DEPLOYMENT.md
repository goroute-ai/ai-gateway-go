# Deployment Guide

This guide covers production deployment hardening for GoRoute AI Gateway. For
upgrade sequencing and migration notes, see [UPGRADING.md](./UPGRADING.md).

## Helm Chart

The chart lives in [`deployments/helm/goroute`](../deployments/helm/goroute).

### Pod security defaults

The chart renders the following Pod Security Standards (restricted) settings by
default:

- `podSecurityContext.runAsNonRoot: true` and non-zero `runAsUser`/`runAsGroup`
- `podSecurityContext.seccompProfile.type: RuntimeDefault`
- `automountServiceAccountToken: false` on the gateway Deployment and migration Job
- container `allowPrivilegeEscalation: false`, `readOnlyRootFilesystem: true`, and
  `capabilities.drop: ["ALL"]`

The gateway does not call the Kubernetes API. If you add sidecars or controllers
that require an API token, override the pod spec explicitly rather than enabling
token automount for the gateway.

### NetworkPolicy egress

`networkPolicy.enabled` defaults to `true`. Egress is destination-scoped per
dependency: DNS, PostgreSQL, Redis, HTTPS upstreams, and an optional OIDC port.
The built-in HTTPS rule excludes cloud metadata and private ranges:

```yaml
networkPolicy:
  enabled: true
  egress:
    dns:
      to:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: kube-system
          podSelector:
            matchLabels:
              k8s-app: kube-dns
    postgres:
      to:
        - podSelector:
            matchLabels:
              app.kubernetes.io/name: postgresql
    redis:
      to:
        - podSelector:
            matchLabels:
              app.kubernetes.io/name: redis
    https:
      # Public upstream LLM providers.
      to:
        - ipBlock:
            cidr: 0.0.0.0/0
            except:
              - 169.254.169.254/32
              - 127.0.0.0/8
              - 10.0.0.0/8
              - 172.16.0.0/12
              - 192.168.0.0/16
        - ipBlock:
            cidr: "::/0"
            except:
              - "::1/128"
              - "fe80::/10"
              - "fc00::/7"
    oidc:
      to: []
    otel:
      # Example destination-scoped rule for an in-cluster OpenTelemetry Collector:
      # to:
      #   - namespaceSelector:
      #       matchLabels:
      #         kubernetes.io/metadata.name: observability
      #     podSelector:
      #       matchLabels:
      #         app.kubernetes.io/name: otel-collector
      to: []
  egressPorts:
    postgres: 5432
    redis: 6379
    https: 443
    oidc: 0
    otel: 0 # Set to 4318 alongside a scoped networkPolicy.egress.otel.to selector for OTLP/HTTP export.
```

Set an empty `to` list only when you intentionally allow every destination on
that port. Both `egressPorts.oidc` and `egressPorts.otel` default to `0`
(closed) so optional egress rules are never opened to arbitrary destinations by
default. For an in-cluster egress proxy, OpenTelemetry Collector, private model
endpoint, or internal OIDC IdP, configure explicit `podSelector`,
`namespaceSelector`, or `ipBlock` entries for those destinations.

### Migrations

The chart's optional pre-install/pre-upgrade Job runs the dedicated
`gateway migrate` subcommand. Production deployments
keep `storage.auto_migrate: false` and rely on this Job, or run
`gateway migrate -config /etc/goroute/config.yaml` as a release step:

```yaml
migration:
  enabled: true
  command: [] # defaults to /app/ai-gateway migrate -config <config>
```

Use `gateway migrate --dry-run` to verify checksums and pending migrations
without applying them. Because the migration Job executes as a Helm
`pre-install,pre-upgrade` hook referencing `goroute.secretName`, fresh
`helm install` runs with `migration.enabled: true` require a pre-provisioned
Secret via `secrets.existingSecret` (with `secrets.create: false`).

## Monitoring & Alerting

Reference Prometheus recording and alerting rules live in
[`deployments/monitoring/prometheus-alerts.yaml`](../deployments/monitoring/prometheus-alerts.yaml).
They include multi-window 99.9% availability SLO burn-rate alerts (`14.4x`
critical fast burn, `6x` warning slow burn) plus data-plane health alerts for
high error rate, p99 latency, FinOps spend outbox dead-letter quarantine, quota
recovery failures, Redis routing-signal degradation, and credential vault
decryption failures.

Validate and unit-test the rules with `promtool`:

```bash
make test-verify-slo
```

## Raw Kubernetes Manifests

[`deployments/k8s/gateway-deployment.yaml`](../deployments/k8s/gateway-deployment.yaml)
mirrors the Helm hardening: `automountServiceAccountToken: false` and a
`RuntimeDefault` seccomp profile at the pod spec, with a read-only root
filesystem, `ALL` capability drop, and TLS-only PostgreSQL + Redis connections
(`postgres-tls` and `redis-tls` secrets).

## Production Compose & Config Validation Smoke Checks

[`deployments/docker-compose.prod.yml`](../deployments/docker-compose.prod.yml)
runs both PostgreSQL 16 and Redis 8 over TLS, keeps backing services internal-only,
reads `REDIS_PASSWORD` from a `0600` tmpfs config rather than container argv,
mounts a persistent `gateway_files` volume at `/var/lib/goroute/files`, and
hardens both `gateway-migrate` and `ai-gateway` with `user: "65532:65532"`,
`read_only: true`, `cap_drop: ["ALL"]`, and `no-new-privileges:true`.

Verify Compose and Helm production config parity locally (using `ai-gateway -validate-config`):

```bash
make release-gate-test
```

## Release Workflow Safety

`release.yml` is the single entry point for tag pushes (`v*`) and manual release
dispatches. It verifies the exact requested tag once through the reusable `ci.yml`
workflow before running asset packaging (`build-assets` -> `publish-release`) and
delegating multi-arch container publishing & Cosign keyless signing to the reusable
`docker-publish.yml` workflow (preserving the documented Cosign OIDC identity).

Publishing jobs (`publish-release` and `docker-publish.yml`'s `build-and-push`)
are gated behind the protected `release` GitHub Environment (`v*` tags only).
Manual `workflow_dispatch` runs default to `publish: false`, which runs full exact-ref
verification, release-asset packaging, and a multi-arch Docker dry-run build without
creating GitHub Releases, pushing images, signing with Cosign, publishing Helm charts,
updating the Homebrew tap, or sending attestations.

Dry-run a release before cutting a tag:

```text
Actions -> Release Assets -> Run workflow
  tag: v0.4.0-rc.1
  publish: false
```
