#!/usr/bin/env bash
# Validates and unit-tests Prometheus alert rules with promtool, then executes a live 99.9% SLO burn-rate drill.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/../../.." && pwd)"
RULES_FILE="$ROOT_DIR/deployments/monitoring/prometheus-alerts.yaml"
TEST_FILE="$SCRIPT_DIR/alert_rules_test.yaml"
COMPOSE_FILE="$ROOT_DIR/deployments/prod-test/docker-compose.prod-test.yml"
PROJECT="${SLO_COMPOSE_PROJECT:-goroute-prod-slo}"
CERT_DIR="$ROOT_DIR/.tmp/prod-test-certs"
ADMIN_KEY="sk-gw-prod-test-master-admin-key-2026-secure"

ts() { date -u +%Y-%m-%dT%H:%M:%SZ; }
slog() { printf '[%s] [slo-alerts] %s\n' "$(ts)" "$*"; }

compose() { docker compose -p "$PROJECT" -f "$COMPOSE_FILE" "$@"; }

cleanup() {
  local rc=$?
  compose down -v --remove-orphans >/dev/null 2>&1 || true
  rm -rf "$CERT_DIR"
  exit "$rc"
}
trap cleanup EXIT INT TERM

slog "Phase 1: running promtool check rules & promtool test rules (via prom/prometheus:latest)"
docker run --rm --entrypoint promtool \
  -v "$RULES_FILE:/rules/prometheus-alerts.yaml:ro" \
  -v "$TEST_FILE:/tests/alert_rules_test.yaml:ro" \
  prom/prometheus:latest check rules /rules/prometheus-alerts.yaml

docker run --rm --entrypoint promtool \
  -v "$RULES_FILE:/rules/prometheus-alerts.yaml:ro" \
  -v "$TEST_FILE:/tests/alert_rules_test.yaml:ro" \
  prom/prometheus:latest test rules /tests/alert_rules_test.yaml
slog "Phase 1 PASS: all Prometheus alert rules validated and unit-tested cleanly"

slog "Phase 2: executing live 99.9% SLO burn-rate exercise against 2-replica TLS stack"
bash "$ROOT_DIR/deployments/prod-test/gen-certs.sh" "$CERT_DIR" >/dev/null
compose build gateway-migrate prod-test-fixtures >/dev/null
compose up -d >/dev/null

for _ in $(seq 1 90); do
  if curl -fsS --cacert "$CERT_DIR/ca.crt" --resolve "gateway.prod.test:18444:127.0.0.1" "https://gateway.prod.test:18444/readyz" >/dev/null 2>&1 \
     && curl -fsS --cacert "$CERT_DIR/ca.crt" --resolve "gateway.prod.test:18445:127.0.0.1" "https://gateway.prod.test:18445/readyz" >/dev/null 2>&1; then
    break
  fi
  sleep 1
done

adm() {
  local method="$1" path="$2" body="${3:-}"
  if [[ -n "$body" ]]; then
    curl -fsS --cacert "$CERT_DIR/ca.crt" --resolve "gateway.prod.test:18443:127.0.0.1" \
      -X "$method" -H "Authorization: Bearer $ADMIN_KEY" -H "Content-Type: application/json" \
      -d "$body" "https://gateway.prod.test:18443$path"
  else
    curl -fsS --cacert "$CERT_DIR/ca.crt" --resolve "gateway.prod.test:18443:127.0.0.1" \
      -X "$method" -H "Authorization: Bearer $ADMIN_KEY" "https://gateway.prod.test:18443$path"
  fi
}

# Seed org, healthy mock deployment, and fault-500 mock deployment.
org_id="$(adm POST /admin/v1/organizations '{"name":"SLO Drill Org","slug":"slo-drill-org"}' | jq -r .id)"
adm POST "/admin/v1/organizations/$org_id/subscriptions" '{"provider":"openai","is_enabled":true}' >/dev/null
cred_ok="$(adm POST /admin/v1/credentials "{\"org_id\":\"$org_id\",\"provider\":\"openai\",\"name\":\"slo-ok\",\"api_key\":\"sk-mock-slo-ok\",\"base_url\":\"https://fixtures.prod.test:18443/llm/eu/v1\"}" | jq -r .id)"
cred_err="$(adm POST /admin/v1/credentials "{\"org_id\":\"$org_id\",\"provider\":\"openai\",\"name\":\"slo-err\",\"api_key\":\"sk-mock-slo-err\",\"base_url\":\"https://fixtures.prod.test:18443/llm/fault/500/v1\"}" | jq -r .id)"

# Seed a deterministic global model row in PostgreSQL (matching seedCustomGlobalModel in prod_e2e_test.go).
compose exec -T postgres psql -U gateway -d aigateway -v ON_ERROR_STOP=1 -c \
  "INSERT INTO global_models (id, provider, model_name, display_name, input_cost_micros_per_1m, output_cost_micros_per_1m, pricing_status, pricing_version, pricing_provenance_source, max_input_tokens, max_output_tokens, supports_inference, capabilities)
   VALUES ('openai/slo-drill', 'openai', 'slo-drill', 'SLO Drill', 2000000, 8000000, 'verified', 1, 'verification-slo', 128000, 16384, TRUE, '{\"streaming\":\"supported\",\"tools\":\"supported\"}'::jsonb)
   ON CONFLICT (provider, model_name) DO NOTHING;" >/dev/null

mg_ok="$(adm POST /admin/v1/model-groups "{\"org_id\":\"$org_id\",\"alias\":\"slo-healthy\",\"routing_strategy\":\"round_robin\"}" | jq -r .id)"
adm POST /admin/v1/deployments "{\"model_group_id\":\"$mg_ok\",\"global_model_id\":\"openai/slo-drill\",\"credential_id\":\"$cred_ok\",\"deployment_name\":\"dep-slo-ok\",\"weight\":100,\"priority\":1}" >/dev/null
mg_err="$(adm POST /admin/v1/model-groups "{\"org_id\":\"$org_id\",\"alias\":\"slo-fault\",\"routing_strategy\":\"round_robin\"}" | jq -r .id)"
adm POST /admin/v1/deployments "{\"model_group_id\":\"$mg_err\",\"global_model_id\":\"openai/slo-drill\",\"credential_id\":\"$cred_err\",\"deployment_name\":\"dep-slo-err\",\"weight\":100,\"priority\":1}" >/dev/null

vk="$(adm POST /admin/v1/keys "{\"org_id\":\"$org_id\",\"name\":\"slo-vk\",\"allowed_models\":[\"slo-healthy\",\"slo-fault\"]}" | jq -r .raw_key)"

# Inject 45 healthy requests and 5 fault-500 requests (~10% error ratio -> 100x burn on a 99.9% SLO).
ok_cnt=0; err_cnt=0
for _ in $(seq 1 45); do
  c="$(curl -sS -o /dev/null -w '%{http_code}' --cacert "$CERT_DIR/ca.crt" --resolve "gateway.prod.test:18443:127.0.0.1" \
    -H "Authorization: Bearer $vk" -H "Content-Type: application/json" -H "X-Gateway-Cache-Control: bypass" \
    -d '{"model":"slo-healthy","max_tokens":16,"messages":[{"role":"user","content":"slo ok"}]}' \
    "https://gateway.prod.test:18443/v1/chat/completions")"
  [[ "$c" == "200" ]] && ok_cnt=$((ok_cnt + 1)) || err_cnt=$((err_cnt + 1))
done
for _ in $(seq 1 5); do
  c="$(curl -sS -o /dev/null -w '%{http_code}' --cacert "$CERT_DIR/ca.crt" --resolve "gateway.prod.test:18443:127.0.0.1" \
    -H "Authorization: Bearer $vk" -H "Content-Type: application/json" -H "X-Gateway-Cache-Control: bypass" \
    -d '{"model":"slo-fault","max_tokens":16,"messages":[{"role":"user","content":"slo fault"}]}' \
    "https://gateway.prod.test:18443/v1/chat/completions")"
  [[ "$c" == "200" ]] && ok_cnt=$((ok_cnt + 1)) || err_cnt=$((err_cnt + 1))
done

# Aggregate live telemetry from both replicas via /admin/v1/observability/metrics.
m1="$(curl -fsS --cacert "$CERT_DIR/ca.crt" --resolve "gateway.prod.test:18444:127.0.0.1" -H "Authorization: Bearer $ADMIN_KEY" "https://gateway.prod.test:18444/admin/v1/observability/metrics")"
m2="$(curl -fsS --cacert "$CERT_DIR/ca.crt" --resolve "gateway.prod.test:18445:127.0.0.1" -H "Authorization: Bearer $ADMIN_KEY" "https://gateway.prod.test:18445/admin/v1/observability/metrics")"
tot_req=$(( $(printf '%s' "$m1" | jq '.total_requests') + $(printf '%s' "$m2" | jq '.total_requests') ))
tot_err=$(( $(printf '%s' "$m1" | jq '.total_errors') + $(printf '%s' "$m2" | jq '.total_errors') ))

read -r err_ratio sli burn_rate <<<"$(awk -v r="$tot_req" -v e="$tot_err" 'BEGIN { er=(r>0 ? e/r : 0); printf "%.4f %.4f %.1f", er, (1-er)*100, er/0.001 }')"
slog "observed client traffic: ok=$ok_cnt err=$err_cnt | gateway metrics sum: total_requests=$tot_req total_errors=$tot_err"
slog "observed SLI=${sli}% error_ratio=${err_ratio} 99.9%_SLO_burn_rate=${burn_rate}x (fast-burn alert threshold: 14.4x)"

if (( tot_req < 50 || tot_err < 5 )); then
  slog "FAIL: observability metrics did not reconcile with injected traffic (tot_req=$tot_req tot_err=$tot_err)"
  exit 1
fi
if awk -v b="$burn_rate" 'BEGIN { exit !(b > 14.4) }'; then
  slog "PASS: live SLO burn-rate drill reconciled ground truth and crossed GoRouteSLOFastBurnCritical threshold (${burn_rate}x > 14.4x)"
else
  slog "FAIL: expected burn rate > 14.4x, got ${burn_rate}x"
  exit 1
fi
