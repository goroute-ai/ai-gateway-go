#!/usr/bin/env bash
set -euo pipefail

: "${COMPOSE_FILE:?}"
: "${COMPOSE_PROJECT_NAME:?}"
: "${REPORT_DIR:?}"
: "${CA_CERT:?}"
: "${BASE_URL:?}"

compose() { docker compose -p "$COMPOSE_PROJECT_NAME" -f "$COMPOSE_FILE" "$@"; }
ts() { date -u +%Y-%m-%dT%H:%M:%SZ; }
clog() { printf '[%s] [chaos-pg] %s\n' "$(ts)" "$*" >&2; }

probe() {
  local label="$1"
  local code
  code="$(curl -sS -o /dev/null -w '%{http_code}' --cacert "$CA_CERT" \
    --resolve "gateway.prod.test:18443:127.0.0.1" "$BASE_URL/readyz" || true)"
  clog "$label status=$code"
  echo "$code"
}

clog "==> starting postgres pause chaos"
before="$(probe before)"
clog "pausing postgres"
compose pause postgres >/dev/null
sleep 3
during="$(probe during_pause)"
clog "unpausing postgres"
t0=$(date +%s)
compose unpause postgres >/dev/null
recovered=""
for _ in $(seq 1 90); do
  recovered="$(probe recovery)"
  [[ "$recovered" == "200" ]] && break
  sleep 1
done
elapsed=$(( $(date +%s) - t0 ))
if [[ "$recovered" != "200" ]]; then
  clog "FAIL: gateway did not recover to 200 after PostgreSQL resume (${elapsed}s)"
  exit 1
fi
# Wait for PostgreSQL itself to report healthy before the next chaos action.
for _ in $(seq 1 60); do
  if compose ps postgres 2>/dev/null | grep -q "(healthy)"; then
    break
  fi
  sleep 1
done
clog "PASS: PostgreSQL pause recovered in ${elapsed}s (before=$before during=$during after=$recovered)"
