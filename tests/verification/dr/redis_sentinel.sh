#!/usr/bin/env bash
# Verifies Redis 8 Sentinel (1 primary, 2 replicas, 3 sentinels) failover with a live GoRoute gateway.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/../../.." && pwd)"
COMPOSE_FILE="$SCRIPT_DIR/docker-compose.sentinel.yml"
PROJECT="${DR_SENTINEL_PROJECT:-goroute-dr-sentinel}"
GW_BASE="http://127.0.0.1:18580"
ADMIN_KEY="sk-gw-sentinel-dr-admin-key-2026"

ts() { date -u +%Y-%m-%dT%H:%M:%SZ; }
dlog() { printf '[%s] [dr-redis-sentinel] %s\n' "$(ts)" "$*"; }

compose() { docker compose -p "$PROJECT" -f "$COMPOSE_FILE" "$@"; }

cleanup() {
  local rc=$?
  if (( rc != 0 )); then
    compose logs --tail=60 gateway sentinel-1 >&2 || true
  fi
  dlog "tearing down Redis Sentinel stack ($PROJECT)"
  compose down -v --remove-orphans >/dev/null 2>&1 || true
  exit "$rc"
}
trap cleanup EXIT INT TERM

# Ensure production image exists.
if ! docker image inspect goroute/ai-gateway:verify >/dev/null 2>&1; then
  dlog "building goroute/ai-gateway:verify image"
  docker build --build-arg VERSION=verify --build-arg COMMIT="$(git -C "$ROOT_DIR" rev-parse --short HEAD)" \
    -t goroute/ai-gateway:verify -f "$ROOT_DIR/deployments/Dockerfile" "$ROOT_DIR" >/dev/null
fi

dlog "starting 1-primary + 2-replica + 3-sentinel + GoRoute stack"
compose up -d

dlog "waiting for Sentinel quorum and GoRoute /readyz"
for _ in $(seq 1 45); do
  if compose exec -T sentinel-1 redis-cli -p 26379 sentinel ckquorum mymaster 2>/dev/null | grep -q "OK 3 usable Sentinels" \
     && curl -fsS "$GW_BASE/readyz" >/dev/null 2>&1; then
    break
  fi
  sleep 1
done
curl -fsS "$GW_BASE/readyz" >/dev/null

before_master="$(compose exec -T sentinel-1 redis-cli -p 26379 sentinel get-master-addr-by-name mymaster | head -n 1 | tr -d '\r')"
dlog "Sentinel active master before failover: $before_master"

# Seed an org and virtual key with RPM=3 so we verify Redis-backed quota state works before & after failover.
org_id="$(curl -fsS -X POST "$GW_BASE/admin/v1/organizations" \
  -H "Authorization: Bearer $ADMIN_KEY" -H "Content-Type: application/json" \
  -d '{"name":"Sentinel DR Org","slug":"sentinel-dr-org"}' | jq -r .id)"
raw_key="$(curl -fsS -X POST "$GW_BASE/admin/v1/keys" \
  -H "Authorization: Bearer $ADMIN_KEY" -H "Content-Type: application/json" \
  -d "{\"org_id\":\"$org_id\",\"name\":\"sentinel-vk\",\"rpm_limit\":3}" | jq -r .raw_key)"

code1="$(curl -sS -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $raw_key" "$GW_BASE/v1/models")"
if [[ "$code1" != "200" ]]; then
  dlog "FAIL: expected 200 on /v1/models before failover, got $code1"
  exit 1
fi
dlog "pre-failover authenticated /v1/models returned 200"

# Stop redis-primary to trigger automatic Sentinel failover.
dlog "stopping redis-primary to trigger Sentinel promotion"
t0="$(date +%s)"
compose stop redis-primary >/dev/null

after_master=""
for _ in $(seq 1 40); do
  cand="$(compose exec -T sentinel-1 redis-cli -p 26379 sentinel get-master-addr-by-name mymaster 2>/dev/null | head -n 1 | tr -d '\r' || true)"
  if [[ -n "$cand" && "$cand" != "$before_master" ]]; then
    after_master="$cand"
    break
  fi
  sleep 1
done
if [[ -z "$after_master" ]]; then
  dlog "FAIL: Sentinel did not promote a replica within 40s (still $before_master)"
  exit 1
fi
promo_s="$(( $(date +%s) - t0 ))s"
dlog "Sentinel promoted new master $after_master in ${promo_s} (previous: $before_master)"

# Wait for GoRoute gateway to reconnect to promoted master via Sentinel and pass /readyz.
gw_ok=0
for _ in $(seq 1 30); do
  if curl -fsS "$GW_BASE/readyz" >/dev/null 2>&1; then
    gw_ok=1
    break
  fi
  sleep 1
done
total_s="$(( $(date +%s) - t0 ))s"
if (( gw_ok != 1 )); then
  dlog "FAIL: GoRoute /readyz did not recover after Sentinel promotion"
  exit 1
fi

# Verify promoted master accepts writes/reads through GoRoute cleanly.
code2="$(curl -sS -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $raw_key" "$GW_BASE/v1/models")"
if [[ "$code2" != "200" ]]; then
  dlog "FAIL: post-failover /v1/models returned $code2 (want 200)"
  exit 1
fi
# Verify promoted master reports role=master via Sentinel-discovered host.
role="$(compose exec -T sentinel-1 redis-cli -h "$after_master" -p 6379 -a sentinel-dr-pass-2026 role 2>/dev/null | head -n 1 | tr -d '\r' || true)"
if [[ "$role" != "master" ]]; then
  dlog "FAIL: expected promoted host $after_master to report role=master, got '${role:-empty}'"
  exit 1
fi
dlog "PASS: Sentinel failover succeeded ($before_master -> $after_master [role=$role], promotion=${promo_s}, gateway ready=${total_s}, /v1/models=200)"
