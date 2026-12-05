#!/usr/bin/env bash
# Validates Helm manifests with kubeconform and verifies live kind cluster rollout,
# pre-install migration Job, PDB, rolling restart, helm upgrade, and helm rollback.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/../../.." && pwd)"
CHART_DIR="$ROOT_DIR/deployments/helm/goroute"
CLUSTER_NAME="${KIND_CLUSTER_NAME:-goroute-verify}"
NAMESPACE="goroute-test"
IMAGE="goroute/ai-gateway:verify"
PF_PID=""
PROBE_PID=""
PROBE_LOG="$(mktemp "${TMPDIR:-/tmp}/goroute-kind-probe.XXXXXX.log")"
RENDERED_YAML="$(mktemp "${TMPDIR:-/tmp}/goroute-helm-rendered.XXXXXX.yaml")"
TMP_CHART_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/goroute-helm-chart.XXXXXX")"
LOCAL_CHART="$TMP_CHART_ROOT/goroute"

ts() { date -u +%Y-%m-%dT%H:%M:%SZ; }
klog() { printf '[%s] [k8s-kind] %s\n' "$(ts)" "$*"; }

cleanup() {
  local rc=$?
  if [[ -n "$PROBE_PID" ]]; then kill "$PROBE_PID" >/dev/null 2>&1 || true; wait "$PROBE_PID" >/dev/null 2>&1 || true; fi
  if [[ -n "$PF_PID" ]]; then kill "$PF_PID" >/dev/null 2>&1 || true; wait "$PF_PID" >/dev/null 2>&1 || true; fi
  if (( rc != 0 )); then
    kubectl --context "kind-${CLUSTER_NAME}" -n "$NAMESPACE" get pods,jobs,pdb,svc >&2 || true
    kubectl --context "kind-${CLUSTER_NAME}" -n "$NAMESPACE" logs -l app.kubernetes.io/name=goroute --tail=40 >&2 || true
  fi
  klog "deleting isolated kind cluster $CLUSTER_NAME"
  kind delete cluster --name "$CLUSTER_NAME" >/dev/null 2>&1 || true
  rm -rf "$PROBE_LOG" "$RENDERED_YAML" "$TMP_CHART_ROOT"
  exit "$rc"
}
trap cleanup EXIT INT TERM

for bin in kind kubectl helm kubeconform docker; do
  command -v "$bin" >/dev/null 2>&1 || { klog "FAIL: required binary '$bin' not installed"; exit 1; }
done

klog "Phase 1: running helm_security_test.sh and kubeconform -strict validation"
bash "$ROOT_DIR/tests/release/helm_security_test.sh"

# Stage offline chart copy without optional Bitnami subchart dependencies (matches helm_security_test.sh).
cp -R "$CHART_DIR" "$LOCAL_CHART"
rm -f "$LOCAL_CHART/Chart.lock"
sed '/^dependencies:/,$d' "$LOCAL_CHART/Chart.yaml" > "$LOCAL_CHART/Chart.yaml.tmp"
mv "$LOCAL_CHART/Chart.yaml.tmp" "$LOCAL_CHART/Chart.yaml"

SYNTH_KEK="$(openssl rand -hex 32)"

helm template goroute "$LOCAL_CHART" \
  --set replicaCount=2 \
  --set migration.enabled=true \
  --set podDisruptionBudget.enabled=true \
  --set networkPolicy.enabled=true \
  --set secrets.postgresDSN="postgres://gateway:kind-pg-pass-2026@postgres:5432/aigateway?sslmode=verify-full" \
  --set secrets.masterAdminKey="sk-gw-kind-test-master-key-2026" \
  --set secrets.masterEncryptionKey="$SYNTH_KEK" \
  --set secrets.sessionSecret="kind-test-session-secret-0123456789abcdef0123456789abcdef" \
  >"$RENDERED_YAML"
kubeconform -strict -summary "$RENDERED_YAML"

# Also validate opt-in destination-scoped OTLP/HTTP NetworkPolicy egress (port 4318) with kubeconform -strict.
RENDERED_OTEL_YAML="$(mktemp "${TMPDIR:-/tmp}/goroute-helm-otel-rendered.XXXXXX.yaml")"
helm template goroute "$LOCAL_CHART" \
  --set replicaCount=2 \
  --set migration.enabled=true \
  --set podDisruptionBudget.enabled=true \
  --set networkPolicy.enabled=true \
  --set networkPolicy.egressPorts.otel=4318 \
  --set 'networkPolicy.egress.otel.to[0].namespaceSelector.matchLabels.kubernetes\.io/metadata\.name=observability' \
  --set 'networkPolicy.egress.otel.to[0].podSelector.matchLabels.app\.kubernetes\.io/name=otel-collector' \
  --set secrets.postgresDSN="postgres://gateway:kind-pg-pass-2026@postgres:5432/aigateway?sslmode=verify-full" \
  --set secrets.masterAdminKey="sk-gw-kind-test-master-key-2026" \
  --set secrets.masterEncryptionKey="$SYNTH_KEK" \
  --set secrets.sessionSecret="kind-test-session-secret-0123456789abcdef0123456789abcdef" \
  >"$RENDERED_OTEL_YAML"
kubeconform -strict -summary "$RENDERED_OTEL_YAML"
rm -f "$RENDERED_OTEL_YAML"
klog "Phase 1 PASS: Helm security assertions and kubeconform -strict (default + opt-in OTLP NetworkPolicy) passed"

# Ensure production distroless image is built and fresh.
if ! docker image inspect "$IMAGE" >/dev/null 2>&1; then
  klog "building $IMAGE"
  docker build --build-arg VERSION=verify --build-arg COMMIT="$(git -C "$ROOT_DIR" rev-parse --short HEAD)" \
    -t "$IMAGE" -f "$ROOT_DIR/deployments/Dockerfile" "$ROOT_DIR" >/dev/null
fi

klog "Phase 2: creating isolated kind cluster '$CLUSTER_NAME' and loading $IMAGE"
kind delete cluster --name "$CLUSTER_NAME" >/dev/null 2>&1 || true
kind create cluster --name "$CLUSTER_NAME" --wait 120s
kind load docker-image "$IMAGE" --name "$CLUSTER_NAME"

KCTL=(kubectl --context "kind-${CLUSTER_NAME}")
"${KCTL[@]}" create namespace "$NAMESPACE"

klog "deploying in-cluster PostgreSQL 16 and Redis 8 into namespace $NAMESPACE"
"${KCTL[@]}" -n "$NAMESPACE" apply -f - <<'EOF'
apiVersion: apps/v1
kind: Deployment
metadata:
  name: postgres
spec:
  replicas: 1
  selector:
    matchLabels: { app: postgres }
  template:
    metadata:
      labels: { app: postgres }
    spec:
      containers:
        - name: postgres
          image: postgres:16-alpine
          env:
            - name: POSTGRES_USER
              value: gateway
            - name: POSTGRES_PASSWORD
              value: kind-pg-pass-2026
            - name: POSTGRES_DB
              value: aigateway
          ports:
            - containerPort: 5432
          readinessProbe:
            exec: { command: ["pg_isready", "-U", "gateway", "-d", "aigateway"] }
            initialDelaySeconds: 2
            periodSeconds: 2
---
apiVersion: v1
kind: Service
metadata:
  name: postgres
spec:
  selector: { app: postgres }
  ports:
    - port: 5432
      targetPort: 5432
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: redis
spec:
  replicas: 1
  selector:
    matchLabels: { app: redis }
  template:
    metadata:
      labels: { app: redis }
    spec:
      containers:
        - name: redis
          image: redis:8-alpine
          args: ["redis-server", "--requirepass", "kind-redis-pass-2026", "--save", "", "--appendonly", "no"]
          ports:
            - containerPort: 6379
          readinessProbe:
            exec: { command: ["redis-cli", "-a", "kind-redis-pass-2026", "ping"] }
            initialDelaySeconds: 1
            periodSeconds: 2
---
apiVersion: v1
kind: Service
metadata:
  name: redis
spec:
  selector: { app: redis }
  ports:
    - port: 6379
      targetPort: 6379
EOF

"${KCTL[@]}" -n "$NAMESPACE" rollout status deployment/postgres --timeout=120s
"${KCTL[@]}" -n "$NAMESPACE" rollout status deployment/redis --timeout=120s

klog "creating pre-provisioned Kubernetes Secret (goroute-secrets) for pre-install migration Job"
"${KCTL[@]}" -n "$NAMESPACE" create secret generic goroute-secrets \
  --from-literal=GATEWAY_POSTGRES_DSN="postgres://gateway:kind-pg-pass-2026@postgres:5432/aigateway?sslmode=disable" \
  --from-literal=GATEWAY_REDIS_PASS="kind-redis-pass-2026" \
  --from-literal=GATEWAY_MASTER_ADMIN_KEY="sk-gw-kind-test-master-key-2026" \
  --from-literal=GATEWAY_MASTER_ENCRYPTION_KEY="$SYNTH_KEK" \
  --from-literal=GATEWAY_SESSION_SECRET="kind-test-session-secret-0123456789abcdef0123456789abcdef"

klog "Phase 3: installing GoRoute Helm chart (2 replicas, migration Job, PDB, drain_delay=5s)"
HELM_COMMON_ARGS=(
  --kube-context "kind-${CLUSTER_NAME}"
  --namespace "$NAMESPACE"
  --set replicaCount=2
  --set image.repository=goroute/ai-gateway
  --set image.tag=verify
  --set image.pullPolicy=Never
  --set migration.enabled=true
  --set migration.image.repository=goroute/ai-gateway
  --set migration.image.tag=verify
  --set migration.image.pullPolicy=Never
  --set podDisruptionBudget.enabled=true
  --set podDisruptionBudget.minAvailable=1
  --set networkPolicy.enabled=true
  --set autoscaling.enabled=false
  --set secrets.create=false
  --set secrets.existingSecret=goroute-secrets
  --set env.GATEWAY_ENV=production
  --set env.GATEWAY_STORAGE_MODE=postgres
  --set env.GATEWAY_STORAGE_ALLOW_INSECURE_POSTGRES_TLS=true
  --set env.GATEWAY_STORAGE_ALLOW_INSECURE_REDIS_TLS=true
  --set env.GATEWAY_BATCH_DURABLE_WORKERS=false
  --set env.GATEWAY_SERVER_DRAIN_DELAY=5s
  --set env.GATEWAY_REDIS_ADDR=redis:6379
)

helm install goroute "$LOCAL_CHART" "${HELM_COMMON_ARGS[@]}" --wait --timeout 180s

DEPLOY_NAME="$("${KCTL[@]}" -n "$NAMESPACE" get deploy -l app.kubernetes.io/instance=goroute -o jsonpath='{.items[0].metadata.name}')"
SVC_NAME="$("${KCTL[@]}" -n "$NAMESPACE" get svc -l app.kubernetes.io/instance=goroute -o jsonpath='{.items[0].metadata.name}')"
PDB_ALLOWED="$("${KCTL[@]}" -n "$NAMESPACE" get pdb -l app.kubernetes.io/instance=goroute -o jsonpath='{.items[0].status.disruptionsAllowed}')"
klog "Helm install succeeded: deployment=$DEPLOY_NAME service=$SVC_NAME pdb.disruptionsAllowed=$PDB_ALLOWED"
"${KCTL[@]}" -n "$NAMESPACE" get pods,pdb,jobs

klog "Phase 4: port-forwarding Service/$SVC_NAME and running live traffic during kubectl rollout restart + helm upgrade + helm rollback"
"${KCTL[@]}" -n "$NAMESPACE" port-forward "svc/$SVC_NAME" 18588:8080 >/dev/null 2>&1 &
PF_PID=$!
for _ in $(seq 1 30); do
  if curl -fsS http://127.0.0.1:18588/readyz >/dev/null 2>&1; then break; fi
  sleep 0.5
done
curl -fsS http://127.0.0.1:18588/readyz >/dev/null

# Continuous probe against ClusterIP service via a pod-side loop inside the cluster so kube-proxy
# routes cleanly around terminating endpoints without port-forward pod-pinning disconnects.
klog "starting in-cluster zero-downtime service probe pod"
"${KCTL[@]}" -n "$NAMESPACE" run probe --image=curlimages/curl:8.10.1 --restart=Never -- sh -c \
  "ok=0; fail=0; i=0; while [ \$i -lt 120 ]; do code=\$(curl -sS -o /dev/null -w '%{http_code}' --max-time 5 http://${SVC_NAME}:8080/healthz || echo 000); if [ \"\$code\" = 200 ]; then ok=\$((ok+1)); else fail=\$((fail+1)); echo \"FAIL_REQ \$code\"; fi; i=\$((i+1)); sleep 0.25; done; echo \"PROBE_DONE ok=\$ok fail=\$fail\""
sleep 2

klog "triggering kubectl rollout restart deployment/$DEPLOY_NAME under active traffic"
"${KCTL[@]}" -n "$NAMESPACE" rollout restart "deployment/$DEPLOY_NAME"
"${KCTL[@]}" -n "$NAMESPACE" rollout status "deployment/$DEPLOY_NAME" --timeout=120s

klog "running helm upgrade (revision 2) and helm rollback (back to revision 1)"
helm upgrade goroute "$LOCAL_CHART" "${HELM_COMMON_ARGS[@]}" --set podAnnotations.rolloutTest="v2" --wait --timeout 180s
helm rollback goroute 1 --kube-context "kind-${CLUSTER_NAME}" --namespace "$NAMESPACE" --wait --timeout 180s

# Wait for probe pod to complete and inspect results.
"${KCTL[@]}" -n "$NAMESPACE" wait --for=jsonpath='{.status.phase}'=Succeeded pod/probe --timeout=90s || true
probe_out="$("${KCTL[@]}" -n "$NAMESPACE" logs pod/probe 2>/dev/null || true)"
klog "in-cluster rollout probe output: $(printf '%s' "$probe_out" | tail -n 5)"
if ! printf '%s' "$probe_out" | grep -q "PROBE_DONE" || printf '%s' "$probe_out" | grep -q "FAIL_REQ"; then
  klog "FAIL: observed failed requests during Kubernetes rollout/upgrade/rollback: $probe_out"
  exit 1
fi

klog "PASS: kubeconform, Helm security, migration Job, 2-replica PDB, zero-downtime rollout restart, helm upgrade, and helm rollback succeeded on kind"
