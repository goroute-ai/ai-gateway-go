#!/usr/bin/env bash
# Helm/Kubernetes security posture assertions for issue #258 (P1-26(7)).
#
# Validates pod hardening (RuntimeDefault seccomp, no automounted service
# account token) and destination-scoped NetworkPolicy egress in both the Helm
# chart and the raw Kubernetes deployment manifest.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

CHART="deployments/helm/goroute"
RAW="deployments/k8s/gateway-deployment.yaml"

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

# Raw manifest hardening must hold even when helm is unavailable.
assert_contains "$RAW" "automountServiceAccountToken: false" "disables service account token automount"
assert_contains "$RAW" "seccompProfile:" "declares a seccomp profile"
assert_contains "$RAW" "type: RuntimeDefault" "uses RuntimeDefault seccomp"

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

helm lint "$TMP/goroute"
pass "helm lint succeeded"

helm template goroute "$TMP/goroute" \
  --namespace goroute-test \
  --set networkPolicy.enabled=true \
  --set migration.enabled=true \
  > "$TMP/rendered.yaml"
pass "helm template rendered Deployment, migration Job and NetworkPolicy"

assert_count_at_least "$TMP/rendered.yaml" "seccompProfile:" 2 "Deployment and migration Job declare seccomp"
assert_count_at_least "$TMP/rendered.yaml" "type: RuntimeDefault" 2 "Deployment and migration Job use RuntimeDefault seccomp"
assert_count_at_least "$TMP/rendered.yaml" "automountServiceAccountToken: false" 2 "Deployment and migration Job disable token automount"

assert_contains "$TMP/rendered.yaml" "kind: NetworkPolicy" "renders a NetworkPolicy"
assert_contains "$TMP/rendered.yaml" "ipBlock:" "scopes egress with ipBlock destinations"
assert_contains "$TMP/rendered.yaml" "169.254.169.254/32" "excludes cloud metadata from HTTPS egress"
assert_contains "$TMP/rendered.yaml" "k8s-app: kube-dns" "scopes DNS egress to kube-dns"
assert_contains "$TMP/rendered.yaml" "/app/ai-gateway" "runs the gateway migrate entrypoint"
assert_contains "$TMP/rendered.yaml" '- "migrate"' "uses the gateway migrate subcommand"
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
  > "$TMP/rendered-otel.yaml"
assert_contains "$TMP/rendered-otel.yaml" "port: 4318" "renders opt-in OTLP/HTTP egress port 4318"
assert_contains "$TMP/rendered-otel.yaml" "otel-collector" "scopes opt-in OTLP egress to collector pods"

echo "All Helm/Kubernetes security assertions passed."
