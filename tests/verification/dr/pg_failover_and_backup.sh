#!/usr/bin/env bash
# Verifies PostgreSQL 16 pg_dump/pg_restore parity and streaming replication primary-to-standby promotion.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/../../.." && pwd)"
COMPOSE_FILE="$SCRIPT_DIR/docker-compose.pg-ha.yml"
PROJECT="${DR_PG_PROJECT:-goroute-dr-pgha}"
GW_BASE="http://127.0.0.1:18581"
ADMIN_KEY="sk-gw-pg-dr-admin-key-2026"
DUMP_FILE="$(mktemp "${TMPDIR:-/tmp}/goroute-dr-dump.XXXXXX.dump")"

ts() { date -u +%Y-%m-%dT%H:%M:%SZ; }
dlog() { printf '[%s] [dr-pg-ha] %s\n' "$(ts)" "$*"; }

compose() { docker compose -p "$PROJECT" -f "$COMPOSE_FILE" "$@"; }

wait_gw_ready() {
  for _ in $(seq 1 45); do
    if curl -fsS "$GW_BASE/readyz" >/dev/null 2>&1; then
      return 0
    fi
    sleep 1
  done
  dlog "FAIL: gateway did not become ready at $GW_BASE/readyz"
  compose logs --tail=60 gateway >&2 || true
  return 1
}

cleanup() {
  local rc=$?
  if (( rc != 0 )); then
    compose logs --tail=50 pg-primary pg-standby gateway >&2 || true
  fi
  dlog "tearing down PG HA & backup stack ($PROJECT)"
  compose down -v --remove-orphans >/dev/null 2>&1 || true
  rm -f "$DUMP_FILE"
  exit "$rc"
}
trap cleanup EXIT INT TERM

if ! docker image inspect goroute/ai-gateway:verify >/dev/null 2>&1; then
  docker build --build-arg VERSION=verify --build-arg COMMIT="$(git -C "$ROOT_DIR" rev-parse --short HEAD)" \
    -t goroute/ai-gateway:verify -f "$ROOT_DIR/deployments/Dockerfile" "$ROOT_DIR" >/dev/null
fi

dlog "starting PostgreSQL 16 primary + hot standby + restore target + GoRoute"
compose up -d
wait_gw_ready

# Verify streaming replication is active on pg-primary -> pg-standby.
rep_state="$(compose exec -T pg-primary psql -U gateway -d aigateway -tAc "SELECT state FROM pg_stat_replication LIMIT 1;" | tr -d '[:space:]')"
standby_rec="$(compose exec -T pg-standby psql -U gateway -d aigateway -tAc "SELECT pg_is_in_recovery();" | tr -d '[:space:]')"
if [[ "$rep_state" != "streaming" || "$standby_rec" != "t" ]]; then
  dlog "FAIL: expected streaming replication (state=$rep_state, standby_in_recovery=$standby_rec)"
  exit 1
fi
dlog "verified PostgreSQL streaming replication active (state=$rep_state, standby_in_recovery=$standby_rec)"

# Seed org, key, and audit rows through GoRoute API on pg-primary.
org_id="$(curl -fsS -X POST "$GW_BASE/admin/v1/organizations" \
  -H "Authorization: Bearer $ADMIN_KEY" -H "Content-Type: application/json" \
  -d '{"name":"PG DR Org","slug":"pg-dr-org"}' | jq -r .id)"
key_json="$(curl -fsS -X POST "$GW_BASE/admin/v1/keys" \
  -H "Authorization: Bearer $ADMIN_KEY" -H "Content-Type: application/json" \
  -d "{\"org_id\":\"$org_id\",\"name\":\"pg-dr-vk\"}")"
key_id="$(printf '%s' "$key_json" | jq -r .id)"
raw_key="$(printf '%s' "$key_json" | jq -r .raw_key)"
# Insert a deterministic settled spend_logs row so spend counts are reconciled across both backup/restore and standby promotion.
compose exec -T pg-primary psql -U gateway -d aigateway -v ON_ERROR_STOP=1 -c \
  "INSERT INTO spend_logs (id, request_id, org_id, virtual_key_id, endpoint, requested_model, resolved_model, provider, prompt_tokens, completion_tokens, total_tokens, cost_micros, status_code, created_at)
   VALUES ('dr-spend-1', 'req-dr-1', '$org_id', '$key_id', '/v1/chat/completions', 'gpt-4o-mini', 'gpt-4o-mini', 'openai', 100, 50, 150, 600, 200, NOW());" >/dev/null

# Capture ground-truth counts on pg-primary.
counts_primary="$(compose exec -T pg-primary psql -U gateway -d aigateway -tAc \
  "SELECT (SELECT COUNT(*) FROM organizations) || ',' || (SELECT COUNT(*) FROM virtual_keys) || ',' || (SELECT COALESCE(SUM(cost_micros),0) FROM spend_logs) || ',' || (SELECT COUNT(*) FROM audit_logs);")"
dlog "pg-primary ground truth (orgs,keys,spend_micros,audits): $counts_primary"

# --- Part A: pg_dump -Fc -> pg_restore into clean pg-restore container ---
dlog "Part A: running pg_dump -Fc from pg-primary and pg_restore into clean pg-restore"
compose exec -T pg-primary pg_dump -U gateway -d aigateway -Fc >"$DUMP_FILE"
compose exec -T pg-restore pg_restore -U gateway -d aigateway --no-owner --no-privileges <"$DUMP_FILE"

counts_restored="$(compose exec -T pg-restore psql -U gateway -d aigateway -tAc \
  "SELECT (SELECT COUNT(*) FROM organizations) || ',' || (SELECT COUNT(*) FROM virtual_keys) || ',' || (SELECT COALESCE(SUM(cost_micros),0) FROM spend_logs) || ',' || (SELECT COUNT(*) FROM audit_logs);")"
if [[ "$counts_restored" != "$counts_primary" ]]; then
  dlog "FAIL: pg_restore mismatch: restored=$counts_restored want=$counts_primary"
  exit 1
fi
dlog "Part A: switching GoRoute to pg-restore and verifying live key auth + spend reconciliation"
DR_PG_DSN="postgres://gateway:pg-dr-password-2026@pg-restore:5432/aigateway?sslmode=disable" \
  compose up -d --no-deps --force-recreate gateway >/dev/null
wait_gw_ready
code_restore="$(curl -sS -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $raw_key" "$GW_BASE/v1/models")"
if [[ "$code_restore" != "200" ]]; then
  dlog "FAIL: restored gateway /v1/models returned $code_restore (want 200)"
  exit 1
fi
dlog "Part A PASS: pg_dump/pg_restore exact row parity ($counts_restored) and live auth 200 OK"

# --- Part B: Streaming Standby Promotion ---
dlog "Part B: verifying pg-standby has replayed primary transactions, then stopping pg-primary & promoting pg-standby"
for _ in $(seq 1 20); do
  counts_standby="$(compose exec -T pg-standby psql -U gateway -d aigateway -tAc \
    "SELECT (SELECT COUNT(*) FROM organizations) || ',' || (SELECT COUNT(*) FROM virtual_keys) || ',' || (SELECT COALESCE(SUM(cost_micros),0) FROM spend_logs) || ',' || (SELECT COUNT(*) FROM audit_logs);" 2>/dev/null || true)"
  if [[ "$counts_standby" == "$counts_primary" ]]; then break; fi
  sleep 0.5
done
if [[ "$counts_standby" != "$counts_primary" ]]; then
  dlog "FAIL: pg-standby did not catch up (standby=$counts_standby want=$counts_primary)"
  exit 1
fi

t0="$(date +%s)"
compose stop pg-primary >/dev/null
compose exec -T pg-standby psql -U gateway -d aigateway -tAc "SELECT pg_promote(true, 30);" >/dev/null
in_rec_after="$(compose exec -T pg-standby psql -U gateway -d aigateway -tAc "SELECT pg_is_in_recovery();" | tr -d '[:space:]')"
if [[ "$in_rec_after" != "f" ]]; then
  dlog "FAIL: pg-standby remained in recovery after pg_promote ($in_rec_after)"
  exit 1
fi

DR_PG_DSN="postgres://gateway:pg-dr-password-2026@pg-standby:5432/aigateway?sslmode=disable" \
  compose up -d --no-deps --force-recreate gateway >/dev/null
wait_gw_ready
elapsed="$(( $(date +%s) - t0 ))s"

# Verify the promoted standby serves the existing key and accepts new writes.
code_failover="$(curl -sS -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $raw_key" "$GW_BASE/v1/models")"
if [[ "$code_failover" != "200" ]]; then
  dlog "FAIL: promoted standby /v1/models returned $code_failover"
  exit 1
fi
new_org="$(curl -fsS -X POST "$GW_BASE/admin/v1/organizations" \
  -H "Authorization: Bearer $ADMIN_KEY" -H "Content-Type: application/json" \
  -d '{"name":"Post-Failover Org","slug":"post-failover-org"}' | jq -r .id)"
if [[ -z "$new_org" || "$new_org" == "null" ]]; then
  dlog "FAIL: write to promoted PostgreSQL standby failed"
  exit 1
fi
dlog "Part B PASS: PostgreSQL standby promoted in ${elapsed}, 0 lost rows ($counts_standby), post-failover write succeeded (org=$new_org)"
