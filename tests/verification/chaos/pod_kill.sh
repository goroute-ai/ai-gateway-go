#!/usr/bin/env bash
set -euo pipefail

: "${COMPOSE_FILE:?}"
: "${COMPOSE_PROJECT_NAME:?}"
: "${REPORT_DIR:?}"
: "${CA_CERT:?}"
: "${BASE_URL:?}"
: "${POD1_BASE:?}"

compose() { docker compose -p "$COMPOSE_PROJECT_NAME" -f "$COMPOSE_FILE" "$@"; }
ts() { date -u +%Y-%m-%dT%H:%M:%SZ; }
clog() { printf '[%s] [chaos-pod-kill] %s\n' "$(ts)" "$*" >&2; }

probe_lb() {
  local label="$1"
  local code
  code="$(curl -sS -o /dev/null -w '%{http_code}' --cacert "$CA_CERT" \
    --resolve "gateway.prod.test:18443:127.0.0.1" "$BASE_URL/readyz" || true)"
  clog "$label status=$code"
  echo "$code"
}

probe_pod1() {
  local code
  code="$(curl -sS -o /dev/null -w '%{http_code}' --cacert "$CA_CERT" \
    --resolve "gateway.prod.test:18444:127.0.0.1" "$POD1_BASE/readyz" || true)"
  clog "pod1 status=$code"
  echo "$code"
}

clog "==> starting single-replica pod kill chaos"
before="$(probe_lb before)"
clog "sending SIGKILL to ai-gateway-1"
docker kill -s SIGKILL "$(compose ps -q ai-gateway-1)" >/dev/null || true

# Allow the load balancer's passive failure detection window to converge.
during_ok=0
during_last=""
for i in $(seq 1 15); do
  during_last="$(probe_lb "during_${i}")"
  if [[ "$during_last" == "200" ]]; then
    during_ok=1
    break
  fi
  sleep 1
done
if (( during_ok != 1 )); then
  clog "FAIL: load balancer did not converge to 200 within 15s while one replica was down (last=$during_last)"
  exit 1
fi

clog "restarting ai-gateway-1"
t0=$(date +%s)
compose start ai-gateway-1 >/dev/null
pod1_ok=0
for _ in $(seq 1 90); do
  if [[ "$(probe_pod1)" == "200" ]]; then
    pod1_ok=1
    break
  fi
  sleep 1
done
elapsed=$(( $(date +%s) - t0 ))
if (( pod1_ok != 1 )); then
  clog "FAIL: killed replica did not become ready after restart (${elapsed}s)"
  exit 1
fi
clog "PASS: single-replica kill survived; pod1 recovered in ${elapsed}s (before=$before during_last=$during_last pod1=200)"
