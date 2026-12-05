#!/usr/bin/env bash
set -euo pipefail

: "${COMPOSE_FILE:?}"
: "${COMPOSE_PROJECT_NAME:?}"
: "${REPORT_DIR:?}"
: "${CA_CERT:?}"
: "${BASE_URL:?}"

compose() { docker compose -p "$COMPOSE_PROJECT_NAME" -f "$COMPOSE_FILE" "$@"; }
ts() { date -u +%Y-%m-%dT%H:%M:%SZ; }
clog() { printf '[%s] [chaos-redis] %s\n' "$(ts)" "$*" >&2; }

probe() {
  local url="$1" label="$2"
  local code
  code="$(curl -sS -o /dev/null -w '%{http_code}' --cacert "$CA_CERT" \
    --resolve "gateway.prod.test:18443:127.0.0.1" "$url" || true)"
  clog "$label status=$code"
  echo "$code"
}

clog "==> starting redis restart chaos"
before="$(probe "$BASE_URL/readyz" before)"
clog "stopping redis"
compose stop redis >/dev/null
sleep 3
during="$(probe "$BASE_URL/readyz" during_outage)"
clog "restarting redis"
t0=$(date +%s)
compose start redis >/dev/null
recovered=""
for _ in $(seq 1 60); do
  recovered="$(probe "$BASE_URL/readyz" recovery)"
  [[ "$recovered" == "200" ]] && break
  sleep 1
done
elapsed=$(( $(date +%s) - t0 ))
if [[ "$recovered" != "200" ]]; then
  clog "FAIL: gateway did not recover to 200 after Redis restart (${elapsed}s)"
  exit 1
fi
for _ in $(seq 1 60); do
  if compose ps redis 2>/dev/null | grep -q "(healthy)"; then
    break
  fi
  sleep 1
done
clog "PASS: Redis restart recovered in ${elapsed}s (before=$before during=$during after=$recovered)"
