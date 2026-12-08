#!/usr/bin/env bash
# End-to-end verification and resilience test runner.
# Usage: bash tests/verification/run_verification.sh [baseline|preflight|functional|matrix|load|chaos|dr|slo|k8s|ollama|all]
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
COMPOSE_FILE="$ROOT_DIR/deployments/prod-test/docker-compose.prod-test.yml"
COMPOSE_PROJECT="${COMPOSE_PROJECT_NAME:-goroute-verification}"
export COMPOSE_PROJECT_NAME="$COMPOSE_PROJECT"
CERT_DIR="$ROOT_DIR/.tmp/prod-test-certs"
ENV_FILE="$SCRIPT_DIR/.env.local"
REPORT_ROOT="$SCRIPT_DIR/reports"
PHASE="${1:-all}"
KEEP_STACK="${KEEP_STACK:-0}"

RUN_START_EPOCH="$(date +%s)"
RUN_STARTED_UTC="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
STACK_UP=0
SUMMARY_WRITTEN=0
ENV_LOADED=0

mkdir -p "$REPORT_ROOT"
REPORT_DIR="$REPORT_ROOT/$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$REPORT_DIR"
ln -sfn "$REPORT_DIR" "$REPORT_ROOT/latest"
SUMMARY="$REPORT_DIR/summary.md"
RUN_LOG="$REPORT_DIR/run.log"
PHASE_STATUS="$REPORT_DIR/phase-status.tsv"
: >"$PHASE_STATUS"
: >"$RUN_LOG"

ts() { date -u +%Y-%m-%dT%H:%M:%SZ; }
log() {
  local line
  line="$(printf '[%s] ==> %s' "$(ts)" "$*")"
  printf '%s\n' "$line" | tee -a "$RUN_LOG"
}
warn() {
  local line
  line="$(printf '[%s] WARN: %s' "$(ts)" "$*")"
  printf '%s\n' "$line" | tee -a "$RUN_LOG" >&2
}
die() {
  local line
  line="$(printf '[%s] FAIL: %s' "$(ts)" "$*")"
  printf '%s\n' "$line" | tee -a "$RUN_LOG" >&2
  exit 1
}

record() {
  local phase="$1" status="$2" duration="${3:--}" detail="${4:-}"
  printf '%s\t%s\t%s\t%s\n' "$phase" "$status" "$duration" "$detail" >>"$PHASE_STATUS"
}

load_env() {
  if (( ENV_LOADED == 1 )); then
    return 0
  fi
  if ! git -C "$ROOT_DIR" check-ignore -q "$ENV_FILE"; then
    die "$ENV_FILE is NOT gitignored; refusing to continue"
  fi
  if [[ -f "$ENV_FILE" ]]; then
    local mode
    mode="$(stat -f '%Lp' "$ENV_FILE" 2>/dev/null || stat -c '%a' "$ENV_FILE" 2>/dev/null || echo unknown)"
    if [[ "$mode" != "600" && "$mode" != "400" ]]; then
      warn "$ENV_FILE has permissions $mode (expected 600); tightening to 600"
      chmod 600 "$ENV_FILE" || true
    fi
    # shellcheck disable=SC1090
    set -a; source "$ENV_FILE"; set +a
    ENV_LOADED=1
    local configured=()
    for k in OPENAI_API_KEY ANTHROPIC_API_KEY GEMINI_API_KEY GROQ_API_KEY OPENROUTER_API_KEY; do
      if [[ -n "${!k:-}" ]]; then
        configured+=("$k")
      fi
    done
    log "Loaded $ENV_FILE (gitignored, mode=600, configured=${#configured[@]}/5: ${configured[*]:-none})"
  else
    warn "No $ENV_FILE found; live provider phases will report missing credentials."
  fi
}

compose() {
  docker compose -p "$COMPOSE_PROJECT" -f "$COMPOSE_FILE" "$@"
}

without_live_env() {
  env \
    -u OPENAI_API_KEY -u ANTHROPIC_API_KEY -u GEMINI_API_KEY -u GROQ_API_KEY -u OPENROUTER_API_KEY \
    -u PROD_LIVE_OPENAI_API_KEY -u PROD_LIVE_ANTHROPIC_API_KEY -u PROD_LIVE_GEMINI_API_KEY \
    -u PROD_LIVE_GROQ_API_KEY -u PROD_LIVE_OPENROUTER_API_KEY \
    -u GATEWAY_TEST_GEMINI_API_KEY -u OBS_LIVE_GEMINI_API_KEY \
    "$@"
}

collect_container_diagnostics() {
  local include_logs="${1:-0}"
  mkdir -p "$REPORT_DIR/container-logs"
  compose ps -a >"$REPORT_DIR/container-logs/ps.txt" 2>&1 || true
  local cids
  cids="$(compose ps -q 2>/dev/null || true)"
  if [[ -n "$cids" ]]; then
    # shellcheck disable=SC2086
    docker stats --no-stream $cids >"$REPORT_DIR/container-logs/stats.txt" 2>&1 || true
  fi
  if (( include_logs == 1 )); then
    log "Collecting container logs (tail 300) into $REPORT_DIR/container-logs"
    for svc in gateway-migrate ai-gateway-1 ai-gateway-2 postgres redis keycloak caddy prod-test-fixtures; do
      compose logs --no-color --tail=300 "$svc" >"$REPORT_DIR/container-logs/$svc.log" 2>&1 || true
    done
  fi
}

cleanup() {
  local rc=$?
  set +e
  if (( STACK_UP == 1 )); then
    collect_container_diagnostics "$( (( rc != 0 )) && echo 1 || echo 0 )"
  fi
  if (( SUMMARY_WRITTEN == 0 )); then
    write_summary "$rc"
  fi
  if (( STACK_UP == 1 )); then
    stack_down
  fi
  exit "$rc"
}
trap cleanup EXIT INT TERM

run_logged() {
  local name="$1"; shift
  local logfile="$REPORT_DIR/$name.log"
  local t0 t1 dur rc
  t0="$(date +%s)"
  log "START [$name]"
  {
    printf '[%s] === START %s ===\n' "$(ts)" "$name"
  } >"$logfile"
  set +e
  "$@" 2>&1 | tee -a "$logfile"
  rc="${PIPESTATUS[0]}"
  set -e
  t1="$(date +%s)"
  dur="$(( t1 - t0 ))s"
  if (( rc == 0 )); then
    printf '[%s] === PASS %s (%s) ===\n' "$(ts)" "$name" "$dur" >>"$logfile"
    log "PASS  [$name] (${dur})"
    record "$name" PASS "$dur"
    return 0
  fi
  printf '[%s] === FAIL %s (rc=%d, %s) ===\n' "$(ts)" "$name" "$rc" "$dur" >>"$logfile"
  warn "FAIL  [$name] (rc=${rc}, ${dur}) — see $logfile"
  record "$name" FAIL "$dur" "rc=$rc; see $name.log"
  return "$rc"
}

wait_stack_ready() {
  local t0 ready=0
  t0="$(date +%s)"
  log "Waiting for gateway replicas (:18444, :18445) and fixtures (:18443)"
  for _ in $(seq 1 120); do
    if curl -fsS --cacert "$CERT_DIR/ca.crt" --resolve "gateway.prod.test:18444:127.0.0.1" "https://gateway.prod.test:18444/readyz" >/dev/null 2>&1 \
       && curl -fsS --cacert "$CERT_DIR/ca.crt" --resolve "gateway.prod.test:18445:127.0.0.1" "https://gateway.prod.test:18445/readyz" >/dev/null 2>&1 \
       && curl -fsS --cacert "$CERT_DIR/ca.crt" --resolve "fixtures.prod.test:18443:127.0.0.1" "https://fixtures.prod.test:18443/healthz" >/dev/null 2>&1; then
      ready=1
      break
    fi
    sleep 1
  done
  local elapsed="$(( $(date +%s) - t0 ))s"
  if (( ready != 1 )); then
    die "stack did not become ready within 120s"
  fi
  log "Stack ready in ${elapsed} (LB https://gateway.prod.test:18443; replicas :18444/:18445)"
}

stack_up() {
  if (( STACK_UP == 1 )); then
    log "Reusing already-running production-topology stack ($COMPOSE_PROJECT)"
    wait_stack_ready
    return 0
  fi
  log "Generating ephemeral TLS certs into $CERT_DIR"
  bash "$ROOT_DIR/deployments/prod-test/gen-certs.sh" "$CERT_DIR" >"$REPORT_DIR/gen-certs.log" 2>&1
  log "Building production images (gateway-migrate, prod-test-fixtures)"
  compose build gateway-migrate prod-test-fixtures >"$REPORT_DIR/build.log" 2>&1
  log "Starting production-topology stack ($COMPOSE_PROJECT)"
  STACK_UP=1
  compose up -d >"$REPORT_DIR/compose-up.log" 2>&1
  wait_stack_ready
}

stack_down() {
  if [[ "$KEEP_STACK" == "1" ]]; then
    log "KEEP_STACK=1 set: leaving stack $COMPOSE_PROJECT running"
    return 0
  fi
  log "Tearing down stack ($COMPOSE_PROJECT)"
  compose down -v --remove-orphans >"$REPORT_DIR/compose-down.log" 2>&1 || true
  rm -rf "$CERT_DIR"
  STACK_UP=0
}

check_sql_no_orphans() {
  local sql_file="$SCRIPT_DIR/sql/assert_no_orphans.sql"
  if [[ ! -f "$sql_file" ]]; then
    record sql-assert-no-orphans SKIP "-" "assert_no_orphans.sql not found"
    return 0
  fi
  local logfile="$REPORT_DIR/sql-assert-no-orphans.log"
  local t0 t1 dur out bad_rows
  t0="$(date +%s)"
  log "START [sql-assert-no-orphans]"
  set +e
  out="$(compose exec -T postgres psql -U gateway -d aigateway -v ON_ERROR_STOP=1 <"$sql_file" 2>&1)"
  local rc=$?
  set -e
  {
    printf '[%s] === START sql-assert-no-orphans ===\n' "$(ts)"
    printf '%s\n' "$out"
  } >"$logfile"
  t1="$(date +%s)"
  dur="$(( t1 - t0 ))s"
  if (( rc != 0 )); then
    warn "FAIL  [sql-assert-no-orphans] (psql rc=$rc, ${dur})"
    record sql-assert-no-orphans FAIL "$dur" "psql rc=$rc; see sql-assert-no-orphans.log"
    return 1
  fi
  bad_rows="$(compose exec -T postgres psql -U gateway -d aigateway -v ON_ERROR_STOP=1 -tA -F '|' <"$sql_file" 2>/dev/null \
    | awk -F'|' 'NF>=2 { s += $2 } END { print s + 0 }')"
  if [[ -z "$bad_rows" ]]; then bad_rows="err"; fi
  printf '[%s] total_orphan_failures=%s\n' "$(ts)" "$bad_rows" >>"$logfile"
  if [[ "$bad_rows" != "0" ]]; then
    warn "FAIL  [sql-assert-no-orphans] (failures=$bad_rows, ${dur})"
    record sql-assert-no-orphans FAIL "$dur" "failures=$bad_rows; see sql-assert-no-orphans.log"
    return 1
  fi
  log "PASS  [sql-assert-no-orphans] (${dur}, 0 orphaned/dead-lettered rows)"
  record sql-assert-no-orphans PASS "$dur" "0 failures"
  return 0
}

scan_container_logs_for_secrets() {
  local logfile="$REPORT_DIR/secret-log-scan.log"
  local t0 t1 dur gw_logs leaked=0 scanned=0
  t0="$(date +%s)"
  log "START [secret-log-scan]"
  gw_logs="$(compose logs --no-color ai-gateway-1 ai-gateway-2 gateway-migrate caddy 2>&1 || true)"
  local fixed_secrets=(
    "sk-gw-prod-test-master-admin-key-2026-secure"
    "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90"
    "prod-test-hmac-session-secret-0123456789abcdef"
    "goroute-prod-oidc-secret-2026"
    "prod-test-redis-pass-2026"
    "prod-test-pg-password-2026"
    "prod-test-authz-hmac-secret-2026"
    "prod-test-siem-hmac-secret-2026"
  )
  local env_names=(
    OPENAI_API_KEY ANTHROPIC_API_KEY GEMINI_API_KEY GROQ_API_KEY OPENROUTER_API_KEY
    PROD_LIVE_OPENAI_API_KEY PROD_LIVE_ANTHROPIC_API_KEY PROD_LIVE_GEMINI_API_KEY
    PROD_LIVE_GROQ_API_KEY PROD_LIVE_OPENROUTER_API_KEY
    GATEWAY_TEST_GEMINI_API_KEY OBS_LIVE_GEMINI_API_KEY
  )
  : >"$logfile"
  printf '[%s] === START secret-log-scan ===\n' "$(ts)" >>"$logfile"
  for s in "${fixed_secrets[@]}"; do
    scanned=$((scanned + 1))
    if grep -qF -- "$s" <<<"$gw_logs"; then
      printf '[%s] LEAK DETECTED: internal test secret matched in container logs\n' "$(ts)" >>"$logfile"
      leaked=$((leaked + 1))
    fi
  done
  for env_name in "${env_names[@]}"; do
    local val="${!env_name:-}"
    if [[ -n "$val" ]]; then
      scanned=$((scanned + 1))
      if grep -qF -- "$val" <<<"$gw_logs"; then
        printf '[%s] LEAK DETECTED: %s value matched in container logs\n' "$(ts)" "$env_name" >>"$logfile"
        leaked=$((leaked + 1))
      fi
    fi
  done
  t1="$(date +%s)"
  dur="$(( t1 - t0 ))s"
  printf '[%s] scanned=%d leaked=%d (%s)\n' "$(ts)" "$scanned" "$leaked" "$dur" >>"$logfile"
  if (( leaked > 0 )); then
    warn "FAIL  [secret-log-scan] ($leaked secret(s) leaked across $scanned checked; see $logfile)"
    record secret-log-scan FAIL "$dur" "leaked=$leaked"
    return 1
  fi
  log "PASS  [secret-log-scan] (${dur}, 0 leaks across $scanned secrets checked)"
  record secret-log-scan PASS "$dur" "0/$scanned leaked"
  return 0
}

phase_baseline() {
  local ok=0
  if [[ -x "$ROOT_DIR/.agents/skills/goroute-verification-gate/scripts/verify_tier0.sh" ]]; then
    run_logged tier0 without_live_env bash "$ROOT_DIR/.agents/skills/goroute-verification-gate/scripts/verify_tier0.sh" || ok=1
  else
    record tier0 SKIP "-" "verify_tier0.sh not found"
  fi
  run_logged catalog-check without_live_env bash -c "cd '$ROOT_DIR' && go run ./cmd/catalog-sync -check" || ok=1
  if command -v gitleaks >/dev/null 2>&1; then
    run_logged security-scan without_live_env bash -c "cd '$ROOT_DIR' && gitleaks detect --source=. --config=.gitleaks.toml --no-git --redact" || ok=1
  else
    record security-scan SKIP "-" "gitleaks not installed"
  fi
  if command -v semgrep >/dev/null 2>&1; then
    run_logged semgrep without_live_env bash -c "cd '$ROOT_DIR' && semgrep scan --config p/golang --config p/typescript --config .semgrep.yml --severity ERROR --error --metrics off --disable-version-check" || ok=1
  elif command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
    run_logged semgrep without_live_env bash -c "cd '$ROOT_DIR' && source scripts/security-tools.env && docker run --rm -v \"\$PWD:/src:ro\" -w /src -e HOME=/tmp \"\${SEMGREP_IMAGE}\" semgrep scan --config p/golang --config p/typescript --config .semgrep.yml --severity ERROR --error --metrics off --disable-version-check" || ok=1
  else
    record semgrep SKIP "-" "semgrep and Docker unavailable"
  fi
  if command -v govulncheck >/dev/null 2>&1; then
    run_logged govulncheck without_live_env bash -c "cd '$ROOT_DIR' && govulncheck ./..." || ok=1
  else
    record govulncheck SKIP "-" "govulncheck not installed"
  fi
  run_logged docker-build without_live_env bash -c "cd '$ROOT_DIR' && docker build --build-arg VERSION=verify --build-arg COMMIT=$(git -C '$ROOT_DIR' rev-parse --short HEAD) -t goroute/ai-gateway:verify -f deployments/Dockerfile ." || ok=1
  if command -v trivy >/dev/null 2>&1; then
    run_logged trivy bash -c "trivy image --quiet --severity HIGH,CRITICAL --exit-code 0 goroute/ai-gateway:verify" || ok=1
  elif [[ "${VERIFY_TRIVY_DOCKER:-0}" == "1" ]]; then
    run_logged trivy bash -c "cd '$ROOT_DIR' && source scripts/security-tools.env && docker run --rm -v /var/run/docker.sock:/var/run/docker.sock \"\${TRIVY_IMAGE}\" image --quiet --severity HIGH,CRITICAL --exit-code 0 goroute/ai-gateway:verify" || ok=1
  else
    record trivy SKIP "-" "trivy not installed (set VERIFY_TRIVY_DOCKER=1 for Docker)"
  fi
  if command -v helm >/dev/null 2>&1; then
    run_logged helm-lint without_live_env helm lint "$ROOT_DIR/deployments/helm/goroute" || ok=1
  else
    record helm-lint SKIP "-" "helm not installed"
  fi
  return "$ok"
}

phase_preflight() {
  load_env
  local rc=0
  run_logged live-preflight bash -c "cd '$ROOT_DIR' && VERIFY_REQUIRE_ALL_LIVE=1 go test -tags=proddocker,verification -run '^TestVerification_LiveProviderPreflight$' -v -count=1 ./tests/prod-docker/" || rc=1
  if (( rc != 0 )); then
    warn "Live credential preflight failed; see $REPORT_DIR/live-preflight.log"
    if [[ "${VERIFY_CONTINUE_ON_PREFLIGHT_FAIL:-0}" != "1" ]]; then
      return 1
    fi
  fi
  return 0
}

phase_functional() {
  load_env
  stack_up
  local rc=0
  run_logged functional bash -c "cd '$ROOT_DIR' && VERIFY_REQUIRE_ALL_LIVE=1 go test -tags=proddocker,verification -timeout 25m -count=1 -v \
    -run '^TestVerification_(LiveProviderContract|LiveProviderModalityMatrix|UpstreamStreamingFaults|FinOpsSpendReconciliation|ResponseCacheIsolationAndInvalidation)$' \
    ./tests/prod-docker/" || rc=1
  check_sql_no_orphans || rc=1
  scan_container_logs_for_secrets || rc=1
  return "$rc"
}

phase_matrix() {
  load_env
  stack_up
  local rc=0
  run_logged live-matrix bash -c "cd '$ROOT_DIR' && VERIFY_REQUIRE_ALL_LIVE=1 go test -tags=proddocker,verification -timeout 20m -count=1 -v \
    -run '^TestVerification_LiveProviderModalityMatrix$' \
    ./tests/prod-docker/" || rc=1
  check_sql_no_orphans || rc=1
  scan_container_logs_for_secrets || rc=1
  return "$rc"
}

log_k6_metrics() {
  local scenario="$1"
  local file="$REPORT_DIR/k6-$scenario-summary.json"
  if [[ ! -f "$file" ]] || ! command -v jq >/dev/null 2>&1; then
    return 0
  fi
  local summary
  summary="$(jq -r '
    def num(v): if v == null then "n/a" else ((v * 100 | round) / 100 | tostring) end;
    "reqs=\(.metrics.http_reqs.count // 0) rps=\(num(.metrics.http_reqs.rate)) p95=\(num(.metrics.http_req_duration["p(95)"]))ms p99=\(num(.metrics.http_req_duration["p(99)"]))ms fail_rate=\(num((.metrics.http_req_failed.value // 0) * 100))%"
  ' "$file" 2>/dev/null || true)"
  if [[ -n "$summary" ]]; then
    log "METRICS [k6-$scenario] $summary"
  fi
}

phase_load() {
  stack_up
  log "Creating k6 load fixture"
  if ! (cd "$ROOT_DIR" && VERIFY_SETUP_LOAD_FIXTURE=1 VERIFY_REPORT_DIR="$REPORT_DIR" \
      go test -tags=proddocker,verification -run '^TestVerification_LoadFixtureSetup$' -v -count=1 ./tests/prod-docker/) \
      >"$REPORT_DIR/load-fixture.log" 2>&1; then
    warn "FAIL  [load-fixture] — see $REPORT_DIR/load-fixture.log"
    record load-fixture FAIL "-" "see load-fixture.log"
    return 1
  fi
  local fixture="$REPORT_DIR/load-fixture.json"
  if [[ ! -f "$fixture" ]]; then
    record load-fixture FAIL "-" "load-fixture.json missing"
    return 1
  fi
  record load-fixture PASS "-" "fixture seeded"
  local base key model
  base="$(jq -r .base_url "$fixture")"
  key="$(jq -r .api_key "$fixture")"
  model="$(jq -r .model "$fixture")"

  local network="${COMPOSE_PROJECT}_edge_net"
  local rc=0
  local scenarios=(smoke load streaming spike payload)
  if [[ "${VERIFY_INCLUDE_SOAK:-0}" == "1" ]]; then
    scenarios+=(soak)
  fi
  if [[ -n "${VERIFY_K6_SCENARIOS:-}" ]]; then
    IFS=',' read -r -a scenarios <<<"$VERIFY_K6_SCENARIOS"
  fi
  for scenario in "${scenarios[@]}"; do
    run_logged "k6-$scenario" docker run --rm \
      --network "$network" \
      --add-host gateway.prod.test:172.30.10.200 \
      -v "$SCRIPT_DIR/k6:/scripts:ro" \
      -v "$CERT_DIR:/certs:ro" \
      -v "$REPORT_DIR:/reports" \
      -e K6_BASE_URL="$base" \
      -e K6_API_KEY="$key" \
      -e K6_MODEL="$model" \
      "grafana/k6:0.54.0" run --insecure-skip-tls-verify --summary-trend-stats="avg,min,med,max,p(90),p(95),p(99)" --summary-export "/reports/k6-$scenario-summary.json" "/scripts/$scenario.js" || rc=1
    log_k6_metrics "$scenario"
  done
  return "$rc"
}

phase_chaos() {
  stack_up
  local rc=0
  export COMPOSE_FILE COMPOSE_PROJECT_NAME="$COMPOSE_PROJECT" REPORT_DIR CA_CERT="$CERT_DIR/ca.crt"
  export BASE_URL="https://gateway.prod.test:18443"
  export POD1_BASE="https://gateway.prod.test:18444"
  export POD2_BASE="https://gateway.prod.test:18445"
  for script in redis_restart pg_pause pod_kill upstream_faults; do
    if [[ -x "$SCRIPT_DIR/chaos/$script.sh" ]]; then
      run_logged "chaos-$script" bash "$SCRIPT_DIR/chaos/$script.sh" || rc=1
    fi
  done
  run_logged chaos-crash-outbox bash -c "cd '$ROOT_DIR' && go test -tags=proddocker,verification -timeout 10m -count=1 -v \
    -run '^TestVerification_MidStreamCrashAndOutboxResilience$' ./tests/prod-docker/" || rc=1
  check_sql_no_orphans || rc=1
  return "$rc"
}

phase_dr() {
  local rc=0
  for script in redis_cluster redis_sentinel pg_failover_and_backup rolling_upgrade; do
    if [[ -x "$SCRIPT_DIR/dr/$script.sh" ]]; then
      run_logged "dr-$script" bash "$SCRIPT_DIR/dr/$script.sh" || rc=1
    fi
  done
  return "$rc"
}

phase_slo() {
  local rc=0
  run_logged slo-alerts bash "$SCRIPT_DIR/slo/run_alert_slo_drill.sh" || rc=1
  return "$rc"
}

phase_k8s() {
  local rc=0
  run_logged k8s-kind-rollout bash "$SCRIPT_DIR/k8s/kind_rollout.sh" || rc=1
  return "$rc"
}

phase_ollama() {
  local rc=0
  run_logged obs-live-ollama bash "$SCRIPT_DIR/ollama/run_obs_with_ollama.sh" || rc=1
  return "$rc"
}

write_summary() {
  local final_rc="${1:-0}"
  local total_dur="$(( $(date +%s) - RUN_START_EPOCH ))s"
  local overall="PASS"
  if (( final_rc != 0 )); then
    overall="FAIL (exit $final_rc)"
  fi
  {
    echo "# GoRoute Verification Summary"
    echo
    echo "- Started: $RUN_STARTED_UTC"
    echo "- Finished: $(ts)"
    echo "- Total Duration: $total_dur"
    echo "- Phase: \`$PHASE\`"
    echo "- Overall: **$overall**"
    echo "- Commit: \`$(git -C "$ROOT_DIR" rev-parse --short HEAD 2>/dev/null || echo unknown)\`"
    echo "- Report: \`$REPORT_DIR\`"
    echo
    echo "## Phase Results"
    echo
    echo "| Phase | Status | Duration | Detail |"
    echo "| --- | --- | --- | --- |"
    while IFS=$'\t' read -r p s dur d; do
      echo "| $p | $s | ${dur:--} | ${d:-} |"
    done <"$PHASE_STATUS"

    if compgen -G "$REPORT_DIR/k6-*-summary.json" >/dev/null 2>&1 && command -v jq >/dev/null 2>&1; then
      echo
      echo "## k6 Performance Summary"
      echo
      echo "| Scenario | Requests | Throughput (req/s) | p95 (ms) | p99 (ms) | Error Rate (%) |"
      echo "| --- | --- | --- | --- | --- | --- |"
      for f in "$REPORT_DIR"/k6-*-summary.json; do
        local sc
        sc="$(basename "$f" | sed -E 's/^k6-(.+)-summary\.json$/\1/')"
        jq -r --arg sc "$sc" '
          def num(v): if v == null then "n/a" else ((v * 100 | round) / 100 | tostring) end;
          "| \($sc) | \(.metrics.http_reqs.count // 0) | \(num(.metrics.http_reqs.rate)) | \(num(.metrics.http_req_duration["p(95)"])) | \(num(.metrics.http_req_duration["p(99)"])) | \(num((.metrics.http_req_failed.value // 0) * 100)) |"
        ' "$f" 2>/dev/null || true
      done
    fi

    echo
    echo "## Artifacts"
    echo
    echo "- Runner log: \`$REPORT_DIR/run.log\`"
    echo "- Per-phase logs: \`$REPORT_DIR/*.log\`"
    echo "- Container diagnostics: \`$REPORT_DIR/container-logs/\` (ps/stats always when stack ran; full logs on failure)"
    echo "- k6 summaries: \`$REPORT_DIR/k6-*-summary.json\`"
    echo "- Load fixture: \`$REPORT_DIR/load-fixture.json\` (ephemeral virtual key; mode 600)"
  } >"$SUMMARY"
  SUMMARY_WRITTEN=1
  log "Summary written to $SUMMARY (overall=$overall, total=$total_dur)"
}

main() {
  log "Starting GoRoute verification suite (phase=$PHASE, project=$COMPOSE_PROJECT, report=$REPORT_DIR)"
  local rc=0
  case "$PHASE" in
    baseline)
      phase_baseline || rc=1
      record baseline "$( (( rc == 0 )) && echo DONE || echo FAIL )" "-"
      ;;
    preflight)
      phase_preflight || rc=1
      record preflight "$( (( rc == 0 )) && echo DONE || echo FAIL )" "-"
      ;;
    functional)
      phase_functional || rc=1
      record functional "$( (( rc == 0 )) && echo DONE || echo FAIL )" "-"
      ;;
    matrix)
      phase_matrix || rc=1
      record matrix "$( (( rc == 0 )) && echo DONE || echo FAIL )" "-"
      ;;
    load)
      phase_load || rc=1
      record load "$( (( rc == 0 )) && echo DONE || echo FAIL )" "-"
      ;;
    chaos)
      phase_chaos || rc=1
      record chaos "$( (( rc == 0 )) && echo DONE || echo FAIL )" "-"
      ;;
    dr)
      phase_dr || rc=1
      record dr "$( (( rc == 0 )) && echo DONE || echo FAIL )" "-"
      ;;
    slo)
      phase_slo || rc=1
      record slo "$( (( rc == 0 )) && echo DONE || echo FAIL )" "-"
      ;;
    k8s)
      phase_k8s || rc=1
      record k8s "$( (( rc == 0 )) && echo DONE || echo FAIL )" "-"
      ;;
    ollama)
      phase_ollama || rc=1
      record ollama "$( (( rc == 0 )) && echo DONE || echo FAIL )" "-"
      ;;
    all)
      phase_baseline || rc=1
      phase_preflight || rc=1
      phase_functional || rc=1
      phase_load || rc=1
      phase_chaos || rc=1
      ;;
    *)
      die "unknown phase '$PHASE' (baseline|preflight|functional|matrix|load|chaos|dr|slo|k8s|ollama|all)"
      ;;
  esac
  if (( STACK_UP == 1 )); then
    collect_container_diagnostics "$( (( rc != 0 )) && echo 1 || echo 0 )"
  fi
  write_summary "$rc"
  if (( STACK_UP == 1 )); then
    stack_down
  fi
  exit "$rc"
}

main "$@"
