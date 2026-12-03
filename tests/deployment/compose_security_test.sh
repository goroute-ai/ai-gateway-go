#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT_DIR"

echo "==> Checking Compose files for hardcoded default credentials and non-loopback host bindings..."

for f in deployments/docker-compose.yml deployments/docker-compose.prod.yml configs/config.yaml; do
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

# Prod Compose must not publish Postgres/Redis ports and must run GATEWAY_ENV=production
if ! grep -Eq 'GATEWAY_ENV:\s*"production"' deployments/docker-compose.prod.yml; then
  echo "FAIL: deployments/docker-compose.prod.yml does not enforce GATEWAY_ENV=production" >&2
  exit 1
fi
if grep -Eq '5432:5432|6379:6379' deployments/docker-compose.prod.yml; then
  echo "FAIL: deployments/docker-compose.prod.yml exposes Postgres or Redis host ports" >&2
  exit 1
fi

# Both Compose files must fail config rendering when required secrets are absent
if docker compose -f deployments/docker-compose.yml config >/dev/null 2>&1; then
  echo "FAIL: deployments/docker-compose.yml rendered without required secrets" >&2
  exit 1
fi
if docker compose -f deployments/docker-compose.prod.yml config >/dev/null 2>&1; then
  echo "FAIL: deployments/docker-compose.prod.yml rendered without required secrets" >&2
  exit 1
fi

# Both Compose files must render cleanly when synthetic secrets are supplied
SYNTH_PG="synth-pg-pass-001"
SYNTH_REDIS="synth-redis-pass-001"
SYNTH_ADMIN="sk-gw-synth-admin-000000000000"
SYNTH_ENC="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
SYNTH_SESS="bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

POSTGRES_PASSWORD="$SYNTH_PG" \
REDIS_PASSWORD="$SYNTH_REDIS" \
GATEWAY_MASTER_ADMIN_KEY="$SYNTH_ADMIN" \
GATEWAY_MASTER_ENCRYPTION_KEY="$SYNTH_ENC" \
GATEWAY_SESSION_SECRET="$SYNTH_SESS" \
  docker compose -f deployments/docker-compose.yml config >/dev/null

POSTGRES_PASSWORD="$SYNTH_PG" \
REDIS_PASSWORD="$SYNTH_REDIS" \
GATEWAY_MASTER_ADMIN_KEY="$SYNTH_ADMIN" \
GATEWAY_MASTER_ENCRYPTION_KEY="$SYNTH_ENC" \
GATEWAY_SESSION_SECRET="$SYNTH_SESS" \
  docker compose -f deployments/docker-compose.prod.yml config >/dev/null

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

echo "PASS: Compose deployment security checks succeeded."
