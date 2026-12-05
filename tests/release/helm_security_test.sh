#!/usr/bin/env bash
# Helm/Kubernetes security posture assertions for issue #258 (P1-26(7)) and production config validation.
#
# Validates pod hardening (RuntimeDefault seccomp, no automounted service
# account token), required secret rendering, destination-scoped NetworkPolicy
# egress, and runtime gateway -validate-config parity on rendered manifests.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

CHART="deployments/helm/goroute"
RAW="deployments/k8s/gateway-deployment.yaml"
RAW_REDIS="deployments/k8s/redis.yaml"

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

pass() {
  echo "ok - $*"
}

assert_contains() {
  local file="$1" needle="$2" label="$3"
  grep -Fq -- "$needle" "$file" || fail "$file: missing $label (expected: $needle)"
  pass "$file: $label"
}

assert_count_at_least() {
  local file="$1" needle="$2" minimum="$3" label="$4" count
  count="$(grep -Fc -- "$needle" "$file" || true)"
  [ "$count" -ge "$minimum" ] || fail "$file: expected at least $minimum occurrences of '$needle' for $label (found $count)"
  pass "$file: $label ($count occurrences)"
}

[ -f "$CHART/values.yaml" ] || fail "missing Helm chart at $CHART"
[ -f "$RAW" ] || fail "missing raw Kubernetes manifest at $RAW"
[ -f "$RAW_REDIS" ] || fail "missing raw Kubernetes Redis manifest at $RAW_REDIS"

# Raw manifest hardening must hold even when helm is unavailable.
assert_contains "$RAW" "automountServiceAccountToken: false" "disables service account token automount"
assert_contains "$RAW" "seccompProfile:" "declares a seccomp profile"
assert_contains "$RAW" "type: RuntimeDefault" "uses RuntimeDefault seccomp"
assert_contains "$RAW" "rediss://redis:6379" "uses TLS Redis address"
assert_contains "$RAW_REDIS" "--tls-port 6379" "enables TLS on raw Kubernetes Redis"
assert_contains "$RAW_REDIS" "--sni redis" "verifies TLS SNI on raw Kubernetes Redis readinessProbe"

if ! command -v helm >/dev/null 2>&1; then
  echo "SKIP: helm not installed; skipping helm lint/template assertions"
  exit 0
fi

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

# Copy the chart without its remote subchart dependencies so lint/template can
# run offline while still exercising every template in this repository.
cp -R "$CHART" "$TMP/goroute"
rm -f "$TMP/goroute/Chart.lock"
sed '/^dependencies:/,$d' "$TMP/goroute/Chart.yaml" > "$TMP/goroute/Chart.yaml.tmp"
mv "$TMP/goroute/Chart.yaml.tmp" "$TMP/goroute/Chart.yaml"

# Rendering with default empty secrets (secrets.create=true) MUST fail closed.
if helm template goroute "$TMP/goroute" --namespace goroute-test >/dev/null 2>&1; then
  fail "helm template succeeded with empty default secrets (secrets.create=true)"
fi
pass "helm template rejects empty default secrets when secrets.create=true"

SYNTH_DSN="postgres://gateway:synth-pg-pass@postgres:5432/aigateway?sslmode=verify-full"
SYNTH_ADMIN="sk-gw-helm-test-master-admin-key-2026"
SYNTH_ENC="abababababababababababababababababababababababababababababababab"
SYNTH_SESS="helm-test-session-secret-0123456789abcdef0123456789abcdef"

HELM_SECRET_ARGS=(
  --set "secrets.postgresDSN=${SYNTH_DSN}"
  --set "secrets.masterAdminKey=${SYNTH_ADMIN}"
  --set "secrets.masterEncryptionKey=${SYNTH_ENC}"
  --set "secrets.sessionSecret=${SYNTH_SESS}"
)

helm lint "$TMP/goroute" "${HELM_SECRET_ARGS[@]}"
pass "helm lint succeeded with explicit secrets"

helm template goroute "$TMP/goroute" \
  --namespace goroute-test \
  --set networkPolicy.enabled=true \
  --set migration.enabled=true \
  "${HELM_SECRET_ARGS[@]}" \
  > "$TMP/rendered.yaml"
pass "helm template rendered Deployment, migration Job, Secret, and NetworkPolicy"

assert_count_at_least "$TMP/rendered.yaml" "seccompProfile:" 2 "Deployment and migration Job declare seccomp"
assert_count_at_least "$TMP/rendered.yaml" "type: RuntimeDefault" 2 "Deployment and migration Job use RuntimeDefault seccomp"
assert_count_at_least "$TMP/rendered.yaml" "automountServiceAccountToken: false" 2 "Deployment and migration Job disable token automount"

assert_contains "$TMP/rendered.yaml" "kind: NetworkPolicy" "renders a NetworkPolicy"
assert_contains "$TMP/rendered.yaml" "ipBlock:" "scopes egress with ipBlock destinations"
assert_contains "$TMP/rendered.yaml" "169.254.169.254/32" "excludes cloud metadata from HTTPS egress"
assert_contains "$TMP/rendered.yaml" "k8s-app: kube-dns" "scopes DNS egress to kube-dns"
assert_contains "$TMP/rendered.yaml" "/app/ai-gateway" "runs the gateway migrate entrypoint"
assert_contains "$TMP/rendered.yaml" '- "migrate"' "uses the gateway migrate subcommand"
assert_contains "$TMP/rendered.yaml" "rediss://redis:6379" "renders TLS Redis address by default"
assert_contains "$TMP/rendered.yaml" "GATEWAY_SESSION_SECRET" "renders GATEWAY_SESSION_SECRET in Secret"
if grep -Fq -- "port: 4318" "$TMP/rendered.yaml"; then
  fail "$TMP/rendered.yaml: OTLP egress port 4318 must stay closed (egressPorts.otel=0) by default"
fi
pass "$TMP/rendered.yaml: keeps OTLP egress port closed by default"

helm template goroute "$TMP/goroute" \
  --namespace goroute-test \
  --set networkPolicy.enabled=true \
  --set networkPolicy.egressPorts.otel=4318 \
  --set 'networkPolicy.egress.otel.to[0].namespaceSelector.matchLabels.kubernetes\.io/metadata\.name=observability' \
  --set 'networkPolicy.egress.otel.to[0].podSelector.matchLabels.app\.kubernetes\.io/name=otel-collector' \
  "${HELM_SECRET_ARGS[@]}" \
  > "$TMP/rendered-otel.yaml"
assert_contains "$TMP/rendered-otel.yaml" "port: 4318" "renders opt-in OTLP/HTTP egress port 4318"
assert_contains "$TMP/rendered-otel.yaml" "otel-collector" "scopes opt-in OTLP egress to collector pods"

# Durable batch workers without shared filesStorage PVC MUST fail at helm template time.
if helm template goroute "$TMP/goroute" \
  --namespace goroute-test \
  --set-string env.GATEWAY_BATCH_DURABLE_WORKERS=true \
  "${HELM_SECRET_ARGS[@]}" >/dev/null 2>&1; then
  fail "helm template succeeded with GATEWAY_BATCH_DURABLE_WORKERS=true and filesStorage.enabled=false"
fi
pass "helm template rejects durable batch workers when filesStorage.enabled=false"

# Render durable-batch + custom Redis TLS configuration to verify Deployment & migration Job parity.
helm template goroute "$TMP/goroute" \
  --namespace goroute-test \
  --set migration.enabled=true \
  --set-string env.GATEWAY_BATCH_DURABLE_WORKERS=true \
  --set filesStorage.enabled=true \
  --set filesStorage.existingClaim=goroute-files-rwx \
  --set redisTLS.enabled=true \
  --set redisTLS.secretName=redis-tls \
  --set redisTLS.caFile=ca.crt \
  "${HELM_SECRET_ARGS[@]}" \
  > "$TMP/rendered-durable.yaml"
assert_count_at_least "$TMP/rendered-durable.yaml" "GATEWAY_FILE_STORAGE_DIR" 2 "Deployment and migration Job both set GATEWAY_FILE_STORAGE_DIR"
assert_count_at_least "$TMP/rendered-durable.yaml" "GATEWAY_STORAGE_REDIS_TLS_CA_FILE" 2 "Deployment and migration Job both set GATEWAY_STORAGE_REDIS_TLS_CA_FILE"

# Validate actual rendered Helm Deployment & migration Job environments against the real gateway binary.
if command -v go >/dev/null 2>&1; then
  openssl req -x509 -newkey rsa:2048 -nodes \
    -keyout "$TMP/ca.key" -out "$TMP/ca.crt" \
    -days 1 -subj "/CN=goroute-helm-smoke-ca" >/dev/null 2>&1

  GW_BIN="$TMP/ai-gateway"
  ENVEXTRACT_BIN="$TMP/envextract"
  go build -o "$GW_BIN" ./cmd/gateway
  go build -o "$ENVEXTRACT_BIN" ./tests/deployment/envextract

  validate_helm_env() {
    local label="$1"
    local manifest="$2"
    shift 2
    local env_args=()
    while IFS= read -r -d '' entry; do
      env_args+=("$entry")
    done < <("$@" < "$manifest")
    if [ "${#env_args[@]}" -eq 0 ]; then
      fail "envextract returned empty environment for $label"
    fi
    env -i PATH="$PATH" "${env_args[@]}" "$GW_BIN" -config configs/config.yaml -validate-config
    pass "gateway -validate-config passed on rendered $label"
  }

  validate_helm_env "default Helm Deployment" "$TMP/rendered.yaml" \
    "$ENVEXTRACT_BIN" -mode=k8s -kind=Deployment -nul
  validate_helm_env "default Helm migration Job" "$TMP/rendered.yaml" \
    "$ENVEXTRACT_BIN" -mode=k8s -kind=Job -nul
  validate_helm_env "durable-batch+redisTLS Helm Deployment" "$TMP/rendered-durable.yaml" \
    "$ENVEXTRACT_BIN" -mode=k8s -kind=Deployment -nul \
      -rewrite-cert="/etc/goroute/redis-tls/ca.crt=$TMP/ca.crt"
  validate_helm_env "durable-batch+redisTLS Helm migration Job" "$TMP/rendered-durable.yaml" \
    "$ENVEXTRACT_BIN" -mode=k8s -kind=Job -nul \
      -rewrite-cert="/etc/goroute/redis-tls/ca.crt=$TMP/ca.crt"
fi

echo "All Helm/Kubernetes security assertions passed."
