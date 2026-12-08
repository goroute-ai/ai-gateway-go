#!/usr/bin/env bash
# Verifies zero-downtime rolling binary upgrade (dr-v1 -> dr-v2) and rollback (dr-v2 -> dr-v1) under active traffic.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/../../.." && pwd)"
BASE_COMPOSE="$ROOT_DIR/deployments/prod-test/docker-compose.prod-test.yml"
OVERRIDE_COMPOSE="$SCRIPT_DIR/docker-compose.rolling.override.yml"
PROJECT="${DR_ROLLING_PROJECT:-goroute-dr-rolling}"
CERT_DIR="$ROOT_DIR/.tmp/prod-test-certs"
ADMIN_KEY="sk-gw-prod-test-master-admin-key-2026-secure"
PROBE_LOG="$(mktemp "${TMPDIR:-/tmp}/goroute-rolling-probe.XXXXXX.log")"
PROBE_PID=""

ts() { date -u +%Y-%m-%dT%H:%M:%SZ; }
dlog() { printf '[%s] [dr-rolling-upgrade] %s\n' "$(ts)" "$*"; }

compose() { docker compose -p "$PROJECT" -f "$BASE_COMPOSE" -f "$OVERRIDE_COMPOSE" "$@"; }

wait_pod_ready() {
  local port="$1"
  for _ in $(seq 1 60); do
    if curl -fsS --cacert "$CERT_DIR/ca.crt" --resolve "gateway.prod.test:${port}:127.0.0.1" \
       "https://gateway.prod.test:${port}/readyz" >/dev/null 2>&1; then
      return 0
    fi
    sleep 1
  done
  dlog "FAIL: pod on :$port did not become ready"
  return 1
}

cleanup() {
  local rc=$?
  if [[ -n "$PROBE_PID" ]]; then
    kill "$PROBE_PID" >/dev/null 2>&1 || true
    wait "$PROBE_PID" >/dev/null 2>&1 || true
  fi
  if (( rc != 0 )); then
    compose logs --tail=40 ai-gateway-1 ai-gateway-2 caddy >&2 || true
  fi
  dlog "tearing down rolling upgrade stack ($PROJECT)"
  compose down -v --remove-orphans >/dev/null 2>&1 || true
  rm -rf "$CERT_DIR" "$PROBE_LOG"
  exit "$rc"
}
trap cleanup EXIT INT TERM

dlog "building dr-v1 and dr-v2 production images"
COMMIT="$(git -C "$ROOT_DIR" rev-parse --short HEAD)"
docker build --build-arg VERSION=v0.6.0-dr1 --build-arg COMMIT="$COMMIT" -t goroute/ai-gateway:dr-v1 -f "$ROOT_DIR/deployments/Dockerfile" "$ROOT_DIR" >/dev/null
docker build --build-arg VERSION=v0.6.0-dr2 --build-arg COMMIT="$COMMIT" -t goroute/ai-gateway:dr-v2 -f "$ROOT_DIR/deployments/Dockerfile" "$ROOT_DIR" >/dev/null

bash "$ROOT_DIR/deployments/prod-test/gen-certs.sh" "$CERT_DIR" >/dev/null
compose build gateway-migrate prod-test-fixtures >/dev/null

export ROLLING_GW1_IMAGE="goroute/ai-gateway:dr-v1"
export ROLLING_GW2_IMAGE="goroute/ai-gateway:dr-v1"
dlog "starting 2-replica dr-v1 stack with GATEWAY_SERVER_DRAIN_DELAY=5s"
compose up -d >/dev/null
wait_pod_ready 18444
wait_pod_ready 18445

# Seed an org + virtual key for continuous live traffic probe.
org_id="$(curl -fsS --cacert "$CERT_DIR/ca.crt" --resolve "gateway.prod.test:18443:127.0.0.1" \
  -X POST "https://gateway.prod.test:18443/admin/v1/organizations" \
  -H "Authorization: Bearer $ADMIN_KEY" -H "Content-Type: application/json" \
  -d '{"name":"Rolling Upgrade Org","slug":"rolling-upgrade-org"}' | jq -r .id)"
raw_key="$(curl -fsS --cacert "$CERT_DIR/ca.crt" --resolve "gateway.prod.test:18443:127.0.0.1" \
  -X POST "https://gateway.prod.test:18443/admin/v1/keys" \
  -H "Authorization: Bearer $ADMIN_KEY" -H "Content-Type: application/json" \
  -d "{\"org_id\":\"$org_id\",\"name\":\"rolling-vk\"}" | jq -r .raw_key)"

# Start continuous background traffic through Caddy LB (:18443) during the entire upgrade & rollback.
dlog "starting continuous live traffic probe against LB https://gateway.prod.test:18443/v1/models"
(
  while true; do
    code="$(curl -sS -o /dev/null -w '%{http_code}' --max-time 8 --cacert "$CERT_DIR/ca.crt" \
      --resolve "gateway.prod.test:18443:127.0.0.1" \
      -H "Authorization: Bearer $raw_key" "https://gateway.prod.test:18443/v1/models" || echo "000")"
    printf '%s %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$code" >>"$PROBE_LOG"
    sleep 0.1
  done
) &
PROBE_PID=$!
sleep 1

# Step 1: Send SIGTERM to ai-gateway-1 and confirm /readyz immediately returns 503 server_draining during the 5s drain window.
dlog "sending SIGTERM to ai-gateway-1 to verify 503 server_draining during 5s drain window"
gw1_cid="$(compose ps -q ai-gateway-1)"
docker kill -s SIGTERM "$gw1_cid" >/dev/null
saw_draining=0
for _ in $(seq 1 25); do
  body="$(curl -sS -w '\n%{http_code}' --cacert "$CERT_DIR/ca.crt" --resolve "gateway.prod.test:18444:127.0.0.1" \
    "https://gateway.prod.test:18444/readyz" 2>/dev/null || true)"
  code="$(printf '%s' "$body" | tail -n 1)"
  if [[ "$code" == "503" ]] && printf '%s' "$body" | grep -q "server_draining"; then
    saw_draining=1
    dlog "observed /readyz=503 server_draining on pod1 during graceful drain window"
    break
  fi
  sleep 0.2
done
if (( saw_draining != 1 )); then
  dlog "FAIL: did not observe 503 server_draining on pod1 during SIGTERM drain window"
  exit 1
fi
sleep 6

# Step 2: Upgrade ai-gateway-1 to dr-v2, wait ready + active LB re-admission, then roll ai-gateway-2.
dlog "upgrading ai-gateway-1 to dr-v2"
export ROLLING_GW1_IMAGE="goroute/ai-gateway:dr-v2"
compose up -d --no-deps --force-recreate ai-gateway-1 >/dev/null
wait_pod_ready 18444
sleep 2

dlog "upgrading ai-gateway-2 to dr-v2"
export ROLLING_GW2_IMAGE="goroute/ai-gateway:dr-v2"
compose up -d --no-deps --force-recreate ai-gateway-2 >/dev/null
wait_pod_ready 18445
sleep 2
dlog "both replicas upgraded to dr-v2 and ready"

# Step 3: Roll back both replicas to dr-v1 under live traffic.
dlog "rolling back ai-gateway-1 and ai-gateway-2 to dr-v1"
export ROLLING_GW1_IMAGE="goroute/ai-gateway:dr-v1"
compose up -d --no-deps --force-recreate ai-gateway-1 >/dev/null
wait_pod_ready 18444
sleep 2

export ROLLING_GW2_IMAGE="goroute/ai-gateway:dr-v1"
compose up -d --no-deps --force-recreate ai-gateway-2 >/dev/null
wait_pod_ready 18445
sleep 2

kill "$PROBE_PID" >/dev/null 2>&1 || true
wait "$PROBE_PID" >/dev/null 2>&1 || true
PROBE_PID=""

total_reqs="$(wc -l <"$PROBE_LOG" | tr -d '[:space:]')"
failed_reqs="$(awk '$2 != "200" { c++ } END { print c + 0 }' "$PROBE_LOG")"
dlog "live traffic probe summary during upgrade + rollback: total_reqs=$total_reqs failed_reqs=$failed_reqs"
if (( total_reqs < 20 )); then
  dlog "FAIL: expected >=20 live probe requests during rolling upgrade, got $total_reqs"
  exit 1
fi
if (( failed_reqs > 0 )); then
  dlog "FAIL: observed $failed_reqs non-200 responses during rolling upgrade/rollback:"
  awk '$2 != "200"' "$PROBE_LOG" | head -n 20
  exit 1
fi
dlog "PASS: zero-downtime rolling upgrade (dr-v1 -> dr-v2) & rollback (dr-v2 -> dr-v1) verified (0/$total_reqs failed, 503 server_draining confirmed)"
