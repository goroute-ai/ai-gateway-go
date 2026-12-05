#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT_DIR"

echo "==> Checking Compose files for hardcoded default credentials, container hardening, and runtime config validation..."

for f in deployments/docker-compose.yml deployments/docker-compose.prod.yml configs/config.yaml deployments/k8s/secret.example.yaml; do
  if grep -Eq 'sk-gw-master-admin-default-key-change-me|0123456789abcdef0123456789abcdef|dev-local-session-secret-change-me|goroute-gateway-dev-secret' "$f"; then
    echo "FAIL: repository-known default credential found in $f" >&2
    exit 1
  fi
done

# Dev Compose must bind every published port to 127.0.0.1
if grep -Eq '^\s*-\s*"[0-9]+:[0-9]+"' deployments/docker-compose.yml; then
  echo "FAIL: deployments/docker-compose.yml publishes a non-loopback host port" >&2
  exit 1
fi

# Prod Compose must not publish Postgres/Redis ports, must run GATEWAY_ENV=production,
# must enforce container hardening, and must not pass --requirepass in Redis argv.
if ! grep -Eq 'GATEWAY_ENV:\s*"production"' deployments/docker-compose.prod.yml; then
  echo "FAIL: deployments/docker-compose.prod.yml does not enforce GATEWAY_ENV=production" >&2
  exit 1
fi
if grep -Eq '5432:5432|6379:6379' deployments/docker-compose.prod.yml; then
  echo "FAIL: deployments/docker-compose.prod.yml exposes Postgres or Redis host ports" >&2
  exit 1
fi
if grep -Eq -- '--requirepass' deployments/docker-compose.prod.yml; then
  echo "FAIL: deployments/docker-compose.prod.yml passes Redis password via --requirepass argv" >&2
  exit 1
fi
for required_hardening in 'read_only: true' 'cap_drop: \["ALL"\]' 'no-new-privileges:true' 'user: "65532:65532"' 'rediss://redis:6379' 'GATEWAY_FILE_STORAGE_DIR: "/var/lib/goroute/files"' '--sni redis'; do
  if ! grep -Eq -- "$required_hardening" deployments/docker-compose.prod.yml; then
    echo "FAIL: deployments/docker-compose.prod.yml missing required hardening/config pattern: $required_hardening" >&2
    exit 1
  fi
done
if ! grep -Fq -- '--sni redis' deployments/k8s/redis.yaml; then
  echo "FAIL: deployments/k8s/redis.yaml Redis TLS readinessProbe missing --sni redis" >&2
  exit 1
fi

# Gateway reads GATEWAY_REDIS_PASS; a wrong variable name silently omits Redis authentication.
if grep -q 'GATEWAY_REDIS_PASSWORD' deployments/docker-compose.yml deployments/docker-compose.prod.yml; then
  echo "FAIL: Compose uses unrecognized GATEWAY_REDIS_PASSWORD instead of GATEWAY_REDIS_PASS" >&2
  exit 1
fi
for f in deployments/docker-compose.yml deployments/docker-compose.prod.yml; do
  if ! grep -q 'GATEWAY_REDIS_PASS' "$f"; then
    echo "FAIL: $f does not pass Redis authentication to the gateway" >&2
    exit 1
  fi
done

# DOCKERHUB.md must not label dev docker-compose.yml as production
if grep -Eq 'Full Production Stack.*docker-compose\.yml' deployments/DOCKERHUB.md; then
  echo "FAIL: deployments/DOCKERHUB.md still labels dev Compose as Full Production Stack" >&2
  exit 1
fi

SYNTH_PG="synth-pg-pass-001"
SYNTH_REDIS="synth-redis-pass-001"
SYNTH_ADMIN="sk-gw-synth-admin-000000000000"
SYNTH_ENC="abababababababababababababababababababababababababababababababab"
SYNTH_SESS="bcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbc"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

# Generate a real self-signed CA + server cert so pgx/TLS cert-path validation exercises real PEM files.
openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout "$TMP_DIR/ca.key" -out "$TMP_DIR/ca.crt" \
  -days 1 -subj "/CN=goroute-smoke-ca" >/dev/null 2>&1

RENDERED_PROD_COMPOSE=""
if command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then
  # Both Compose files must fail config rendering when required secrets are absent
  if docker compose -f deployments/docker-compose.yml config >/dev/null 2>&1; then
    echo "FAIL: deployments/docker-compose.yml rendered without required secrets" >&2
    exit 1
  fi
  if docker compose -f deployments/docker-compose.prod.yml config >/dev/null 2>&1; then
    echo "FAIL: deployments/docker-compose.prod.yml rendered without required secrets" >&2
    exit 1
  fi

  # Both Compose files must render cleanly when synthetic secrets and TLS paths are supplied
  POSTGRES_PASSWORD="$SYNTH_PG" \
  REDIS_PASSWORD="$SYNTH_REDIS" \
  GATEWAY_MASTER_ADMIN_KEY="$SYNTH_ADMIN" \
  GATEWAY_MASTER_ENCRYPTION_KEY="$SYNTH_ENC" \
  GATEWAY_SESSION_SECRET="$SYNTH_SESS" \
    docker compose -f deployments/docker-compose.yml config >/dev/null

  RENDERED_PROD_COMPOSE="$TMP_DIR/compose.prod.rendered.yaml"
  POSTGRES_PASSWORD="$SYNTH_PG" \
  REDIS_PASSWORD="$SYNTH_REDIS" \
  POSTGRES_TLS_CERT_FILE="$TMP_DIR/ca.crt" \
  POSTGRES_TLS_KEY_FILE="$TMP_DIR/ca.key" \
  POSTGRES_SSLROOTCERT="$TMP_DIR/ca.crt" \
  REDIS_TLS_CERT_FILE="$TMP_DIR/ca.crt" \
  REDIS_TLS_KEY_FILE="$TMP_DIR/ca.key" \
  REDIS_TLS_CA_FILE="$TMP_DIR/ca.crt" \
  GATEWAY_MASTER_ADMIN_KEY="$SYNTH_ADMIN" \
  GATEWAY_MASTER_ENCRYPTION_KEY="$SYNTH_ENC" \
  GATEWAY_SESSION_SECRET="$SYNTH_SESS" \
    docker compose -f deployments/docker-compose.prod.yml config > "$RENDERED_PROD_COMPOSE"
fi

# Runtime config-validation smoke test against configs/config.yaml extracting actual
# rendered environments from docker-compose.prod.yml and deployments/k8s/gateway-deployment.yaml.
if command -v go >/dev/null 2>&1; then
  echo "==> Running gateway -validate-config smoke test on rendered Compose & K8s manifests..."
  GW_BIN="$TMP_DIR/ai-gateway"
  ENVEXTRACT_BIN="$TMP_DIR/envextract"
  go build -o "$GW_BIN" ./cmd/gateway
  go build -o "$ENVEXTRACT_BIN" ./tests/deployment/envextract

  validate_extracted_env() {
    local label="$1"
    local manifest_file="$2"
    shift 2
    local env_args=()
    while IFS= read -r -d '' entry; do
      env_args+=("$entry")
    done < <("$@" < "$manifest_file")
    if [ "${#env_args[@]}" -eq 0 ]; then
      echo "FAIL: envextract returned empty environment for $label" >&2
      exit 1
    fi
    env -i PATH="$PATH" "${env_args[@]}" "$GW_BIN" -config configs/config.yaml -validate-config
  }

  if [ -n "$RENDERED_PROD_COMPOSE" ]; then
    # 1. Rendered gateway-migrate production Compose environment
    validate_extracted_env "compose:gateway-migrate" "$RENDERED_PROD_COMPOSE" \
      "$ENVEXTRACT_BIN" -mode=compose -service=gateway-migrate -nul \
        -rewrite-cert="/etc/goroute/certs/pg-ca.crt=$TMP_DIR/ca.crt"

    # 2. Rendered ai-gateway production Compose environment
    validate_extracted_env "compose:ai-gateway" "$RENDERED_PROD_COMPOSE" \
      "$ENVEXTRACT_BIN" -mode=compose -service=ai-gateway -nul \
        -rewrite-cert="/etc/goroute/certs/pg-ca.crt=$TMP_DIR/ca.crt" \
        -rewrite-cert="/etc/goroute/certs/redis-ca.crt=$TMP_DIR/ca.crt"
  else
    echo "WARN: docker compose unavailable; skipping rendered Compose env extraction" >&2
  fi

  # 3. Rendered deployments/k8s/gateway-deployment.yaml merged with synthetic gateway-secrets
  cat > "$TMP_DIR/k8s-combined.yaml" <<EOF
apiVersion: v1
kind: Secret
metadata:
  name: gateway-secrets
stringData:
  GATEWAY_POSTGRES_DSN: "postgres://gateway:${SYNTH_PG}@postgres:5432/aigateway_test?sslmode=verify-full&sslrootcert=/etc/goroute/certs/pg-ca.crt"
  GATEWAY_REDIS_PASS: "${SYNTH_REDIS}"
  GATEWAY_MASTER_ADMIN_KEY: "${SYNTH_ADMIN}"
  GATEWAY_MASTER_ENCRYPTION_KEY: "${SYNTH_ENC}"
  GATEWAY_SESSION_SECRET: "${SYNTH_SESS}"
---
EOF
  cat deployments/k8s/gateway-deployment.yaml >> "$TMP_DIR/k8s-combined.yaml"
  validate_extracted_env "k8s:gateway-deployment" "$TMP_DIR/k8s-combined.yaml" \
    "$ENVEXTRACT_BIN" -mode=k8s -kind=Deployment -container=gateway -nul \
      -rewrite-cert="/etc/goroute/certs/pg-ca.crt=$TMP_DIR/ca.crt" \
      -rewrite-cert="/etc/goroute/redis-certs/redis-ca.crt=$TMP_DIR/ca.crt"
fi

echo "PASS: Compose deployment security and runtime config validation checks succeeded."
