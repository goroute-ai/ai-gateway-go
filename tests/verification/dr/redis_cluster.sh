#!/usr/bin/env bash
# Verifies 6-node Redis 8 Cluster Lua hash-tag atomicity and live master failover.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/../../.." && pwd)"
COMPOSE_FILE="$ROOT_DIR/deployments/docker-compose.redis-cluster.test.yml"
PROJECT="${DR_REDIS_CLUSTER_PROJECT:-goroute-dr-redis-cluster}"

ts() { date -u +%Y-%m-%dT%H:%M:%SZ; }
dlog() { printf '[%s] [dr-redis-cluster] %s\n' "$(ts)" "$*"; }

compose() { docker compose -p "$PROJECT" -f "$COMPOSE_FILE" "$@"; }

cleanup() {
  local rc=$?
  dlog "tearing down 6-node Redis Cluster ($PROJECT)"
  compose down -v --remove-orphans >/dev/null 2>&1 || true
  exit "$rc"
}
trap cleanup EXIT INT TERM

dlog "starting 6-node Redis 8 Cluster ($COMPOSE_FILE)"
compose up -d --wait

dlog "Phase 1: running TestRedisClusterQuotaSlots against healthy 6-node cluster"
(
  cd "$ROOT_DIR"
  GATEWAY_REQUIRE_REDIS_CLUSTER=1 go test -race -v -count=1 ./internal/ratelimit/... -run '^TestRedisClusterQuotaSlots$'
)

# Wait for all 6 nodes to agree on cluster_state:ok and for all 3 replicas to
# complete initial PSYNC (master_link_status:up) before killing a master;
# otherwise a freshly created replica may skip automatic failover election.
dlog "Phase 2: verifying replica PSYNC readiness before master failover"
sync_ready=0
for _ in $(seq 1 20); do
  synced_replicas=0
  all_ok=1
  for port in 17001 17002 17003 17004 17005 17006; do
    cinfo="$(compose exec -T redis-cluster redis-cli -p "$port" cluster info 2>/dev/null || true)"
    if ! grep -q "cluster_state:ok" <<< "$cinfo" || ! grep -q "cluster_known_nodes:6" <<< "$cinfo"; then
      all_ok=0
      break
    fi
    rinfo="$(compose exec -T redis-cluster redis-cli -p "$port" info replication 2>/dev/null || true)"
    if grep -q "role:slave" <<< "$rinfo" && grep -q "master_link_status:up" <<< "$rinfo"; then
      synced_replicas=$((synced_replicas + 1))
    fi
  done
  if (( all_ok == 1 && synced_replicas == 3 )); then
    sync_ready=1
    break
  fi
  sleep 1
done
if (( sync_ready != 1 )); then
  dlog "FAIL: Redis Cluster replicas did not finish PSYNC (master_link_status:up) within 20s"
  compose exec -T redis-cluster redis-cli -p 17001 cluster nodes || true
  exit 1
fi
dlog "all 6 nodes converged (cluster_state:ok) and 3/3 replicas synced (master_link_status:up)"

# Identify a current master node and crash it to force real cluster slot failover.
dlog "finding a master node and killing it to trigger cluster failover"
master_port=""
for port in 17001 17002 17003 17004 17005 17006; do
  role_line="$(compose exec -T redis-cluster redis-cli -p "$port" role 2>/dev/null | head -n 1 || true)"
  if [[ "$role_line" == "master" ]]; then
    master_port="$port"
    break
  fi
done
if [[ -z "$master_port" ]]; then
  dlog "FAIL: could not locate an active Redis Cluster master on 17001..17006"
  exit 1
fi

dlog "killing Redis Cluster master on port $master_port (SHUTDOWN NOSAVE)"
t0="$(date +%s)"
compose exec -T redis-cluster redis-cli -p "$master_port" SHUTDOWN NOSAVE >/dev/null 2>&1 || true

# Wait for surviving nodes to mark the dead master as fail, elect its replica (3 live masters),
# and restore cluster_state:ok (cluster-node-timeout is 2s in docker-compose.redis-cluster.test.yml).
probe_port=17002
if [[ "$master_port" == "17002" ]]; then probe_port=17001; fi
recovered=0
for _ in $(seq 1 60); do
  nodes="$(compose exec -T redis-cluster redis-cli -p "$probe_port" cluster nodes 2>/dev/null || true)"
  info="$(compose exec -T redis-cluster redis-cli -p "$probe_port" cluster info 2>/dev/null || true)"
  dead_marked="$(printf '%s\n' "$nodes" | grep ":${master_port}@" | grep -c "fail" || true)"
  live_masters="$(printf '%s\n' "$nodes" | grep "master" | grep -vc "fail" || true)"
  if [[ "$dead_marked" -ge 1 && "$live_masters" -eq 3 ]] && grep -q "cluster_state:ok" <<< "$info"; then
    recovered=1
    break
  fi
  sleep 1
done
elapsed="$(( $(date +%s) - t0 ))s"
if (( recovered != 1 )); then
  dlog "FAIL: Redis Cluster did not reach cluster_state:ok within 60s after losing master :$master_port"
  compose exec -T redis-cluster redis-cli -p "$probe_port" cluster nodes || true
  exit 1
fi
dlog "Redis Cluster promoted replica and returned to cluster_state:ok in ${elapsed}"

dlog "Phase 3: re-running TestRedisClusterQuotaSlots against survived post-failover cluster"
(
  cd "$ROOT_DIR"
  GATEWAY_REQUIRE_REDIS_CLUSTER=1 go test -race -v -count=1 ./internal/ratelimit/... -run '^TestRedisClusterQuotaSlots$'
)

dlog "PASS: Redis Cluster hash-tag Lua atomicity verified before and after live master failover (${elapsed})"
