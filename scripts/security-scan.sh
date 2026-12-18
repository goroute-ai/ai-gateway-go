#!/usr/bin/env bash
# Unified local pre-PR security scanner mirroring .github/workflows/ci.yml.
#
# Usage:
#   scripts/security-scan.sh [options]
#
# Options:
#   --history        Also run full git-history secret scanning (gitleaks git)
#   --image          Build the container image and scan HIGH/CRITICAL CVEs (Trivy)
#   --allow-missing  Skip absent local tools with a warning instead of failing closed
#   --sarif <dir>    Write Semgrep SARIF output to <dir>/semgrep.sarif
#   -h, --help       Show this help message
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT}"

# shellcheck source=scripts/security-tools.env
source "${ROOT}/scripts/security-tools.env"

RUN_HISTORY=0
RUN_IMAGE=0
ALLOW_MISSING=0
SARIF_DIR=""

usage() {
  sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --history)
      RUN_HISTORY=1
      ;;
    --image)
      RUN_IMAGE=1
      ;;
    --allow-missing)
      ALLOW_MISSING=1
      ;;
    --sarif)
      shift
      if [ "$#" -eq 0 ] || [ -z "$1" ]; then
        echo "ERROR: --sarif requires a directory argument" >&2
        exit 2
      fi
      SARIF_DIR="$1"
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "ERROR: unknown flag: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
  shift
done

if [ -n "${SARIF_DIR}" ]; then
  mkdir -p "${SARIF_DIR}"
  SARIF_DIR="$(cd "${SARIF_DIR}" && pwd)"
fi

TMP_DIR="$(mktemp -d)"
cleanup() {
  rm -rf "${TMP_DIR}"
}
trap cleanup EXIT

CHECK_NAMES=()
CHECK_STATUSES=()
CHECK_DETAILS=()
BLOCKING_FAILURES=0

record() {
  local name="$1" status="$2" detail="$3"
  CHECK_NAMES+=("${name}")
  CHECK_STATUSES+=("${status}")
  CHECK_DETAILS+=("${detail}")
  if [ "${status}" = "FAIL" ]; then
    BLOCKING_FAILURES=$((BLOCKING_FAILURES + 1))
  fi
}

handle_missing() {
  local name="$1" reason="$2"
  if [ "${ALLOW_MISSING}" -eq 1 ]; then
    echo "WARN: skipping ${name} (${reason})" >&2
    record "${name}" "SKIP" "${reason}"
  else
    echo "ERROR: ${name} unavailable (${reason}); pass --allow-missing to skip" >&2
    record "${name}" "FAIL" "${reason}"
  fi
}

have_docker() {
  command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1
}

run_gitleaks() {
  local bin="${GITLEAKS_BIN:-}"
  if [ -z "${bin}" ] && command -v gitleaks >/dev/null 2>&1; then
    bin="$(command -v gitleaks)"
  fi
  if [ -z "${bin}" ] || [ ! -x "${bin}" ]; then
    handle_missing "gitleaks (working tree)" "gitleaks not installed"
    if [ "${RUN_HISTORY}" -eq 1 ]; then
      handle_missing "gitleaks (git history)" "gitleaks not installed"
    fi
    return
  fi

  echo "==> [security-pr] Gitleaks working-tree scan (--no-git)..."
  if "${bin}" detect --source=. --config=.gitleaks.toml --no-git --redact; then
    record "gitleaks (working tree)" "PASS" "0 leaks"
  else
    record "gitleaks (working tree)" "FAIL" "secret leak detected"
  fi

  if [ "${RUN_HISTORY}" -eq 1 ]; then
    echo "==> [security-pr] Gitleaks full git-history scan..."
    if "${bin}" git --config=.gitleaks.toml --redact; then
      record "gitleaks (git history)" "PASS" "0 leaks"
    else
      record "gitleaks (git history)" "FAIL" "historical secret leak detected"
    fi
  fi
}

run_semgrep_cmd() {
  local runner="$1"
  shift
  if [ "${runner}" = "native" ]; then
    semgrep scan "$@"
  else
    docker run --rm \
      -v "${ROOT}:/src:ro" \
      -w /src \
      -e HOME=/tmp \
      "${SEMGREP_IMAGE}" \
      semgrep scan "$@"
  fi
}

run_semgrep() {
  local runner=""
  if command -v semgrep >/dev/null 2>&1; then
    runner="native"
  elif have_docker; then
    runner="docker"
  else
    handle_missing "semgrep (blocking ERROR)" "neither semgrep binary nor running Docker daemon found"
    handle_missing "semgrep (advisory WARNING)" "neither semgrep binary nor running Docker daemon found"
    return
  fi

  echo "==> [security-pr] Semgrep SAST blocking scan (Go + TypeScript + .semgrep.yml, ERROR via ${runner})..."
  local blocking_args=(
    --no-git-ignore
    --config p/golang
    --config p/typescript
    --config .semgrep.yml
    --severity ERROR
    --error
    --metrics off
    --disable-version-check
  )

  if [ -n "${SARIF_DIR}" ]; then
    local sarif_path="${SARIF_DIR}/semgrep.sarif"
    if run_semgrep_cmd "${runner}" "${blocking_args[@]}" --sarif > "${sarif_path}"; then
      record "semgrep (blocking ERROR)" "PASS" "0 ERROR findings (${runner}; SARIF: ${sarif_path})"
    else
      record "semgrep (blocking ERROR)" "FAIL" "ERROR findings or scan error (${runner}; SARIF: ${sarif_path})"
    fi
  else
    if run_semgrep_cmd "${runner}" "${blocking_args[@]}"; then
      record "semgrep (blocking ERROR)" "PASS" "0 ERROR findings (${runner})"
    else
      record "semgrep (blocking ERROR)" "FAIL" "ERROR findings or scan error (${runner})"
    fi
  fi

  echo "==> [security-pr] Semgrep custom rules advisory scan (.semgrep.yml, WARNING via ${runner})..."
  local advisory_log="${TMP_DIR}/semgrep-advisory.log"
  if run_semgrep_cmd "${runner}" \
      --no-git-ignore \
      --config .semgrep.yml \
      --severity WARNING \
      --metrics off \
      --disable-version-check > "${advisory_log}" 2>&1; then
    cat "${advisory_log}"
    record "semgrep (advisory WARNING)" "PASS" "advisory complete (${runner}, non-blocking)"
  else
    cat "${advisory_log}" >&2
    record "semgrep (advisory WARNING)" "FAIL" "invalid .semgrep.yml or runner error (${runner})"
  fi
}

run_govulncheck() {
  echo "==> [security-pr] Go vulnerability scan (govulncheck ${GOVULNCHECK_VERSION})..."
  if [ -n "${GOVULNCHECK_BIN:-}" ] && [ -x "${GOVULNCHECK_BIN}" ]; then
    if GOWORK=off "${GOVULNCHECK_BIN}" ./... && (cd "${ROOT}/pkg/gateway/client" && GOWORK=off "${GOVULNCHECK_BIN}" ./...); then
      record "govulncheck" "PASS" "0 reachable vulnerabilities"
    else
      record "govulncheck" "FAIL" "vulnerabilities detected"
    fi
  elif command -v go >/dev/null 2>&1; then
    if GOWORK=off go run "golang.org/x/vuln/cmd/govulncheck@${GOVULNCHECK_VERSION}" ./... && \
       (cd "${ROOT}/pkg/gateway/client" && GOWORK=off go run "golang.org/x/vuln/cmd/govulncheck@${GOVULNCHECK_VERSION}" ./...); then
      record "govulncheck" "PASS" "0 reachable vulnerabilities (${GOVULNCHECK_VERSION})"
    else
      record "govulncheck" "FAIL" "vulnerabilities or run error (${GOVULNCHECK_VERSION})"
    fi
  else
    handle_missing "govulncheck" "go toolchain not installed"
  fi
}

run_gosec() {
  if [ ! -f "${ROOT}/.gosec-baseline" ]; then
    record "gosec" "FAIL" "missing .gosec-baseline"
    return
  fi

  local baseline
  baseline="$(grep -vE '^[[:space:]]*(#|$)' "${ROOT}/.gosec-baseline" | paste -sd ';' -)"

  echo "==> [security-pr] Go static security scan (gosec ${GOSEC_VERSION})..."
  if [ -n "${GOSEC_BIN:-}" ] && [ -x "${GOSEC_BIN}" ]; then
    if GOWORK=off "${GOSEC_BIN}" \
        -exclude-generated \
        -exclude-dir=internal/openapi \
        -exclude-dir=internal/a2a/pb \
        -exclude-dir=.kilo \
        -exclude-rules="${baseline}" \
        -fmt=text \
        ./... && \
       (cd "${ROOT}/pkg/gateway/client" && GOWORK=off "${GOSEC_BIN}" -exclude-generated -fmt=text ./...); then
      record "gosec" "PASS" "0 unbaselined findings"
    else
      record "gosec" "FAIL" "new gosec findings detected"
    fi
  elif command -v go >/dev/null 2>&1; then
    if GOWORK=off go run "github.com/securego/gosec/v2/cmd/gosec@${GOSEC_VERSION}" \
        -exclude-generated \
        -exclude-dir=internal/openapi \
        -exclude-dir=internal/a2a/pb \
        -exclude-dir=.kilo \
        -exclude-rules="${baseline}" \
        -fmt=text \
        ./... && \
       (cd "${ROOT}/pkg/gateway/client" && GOWORK=off go run "github.com/securego/gosec/v2/cmd/gosec@${GOSEC_VERSION}" -exclude-generated -fmt=text ./...); then
      record "gosec" "PASS" "0 unbaselined findings (${GOSEC_VERSION})"
    else
      record "gosec" "FAIL" "new gosec findings or run error (${GOSEC_VERSION})"
    fi
  else
    handle_missing "gosec" "go toolchain not installed"
  fi
}

run_npm_audit() {
  if ! command -v npm >/dev/null 2>&1; then
    handle_missing "npm audit (web)" "npm not installed"
    handle_missing "npm audit (tests/ui-e2e)" "npm not installed"
    return
  fi

  local pkg
  for pkg in web tests/ui-e2e; do
    echo "==> [security-pr] npm audit (${pkg}, lockfile-only, high+)..."
    if (cd "${ROOT}/${pkg}" && npm audit --package-lock-only --audit-level=high); then
      record "npm audit (${pkg})" "PASS" "0 high/critical vulnerabilities"
    else
      record "npm audit (${pkg})" "FAIL" "high/critical vulnerabilities detected"
    fi
  done
}

run_image_scan() {
  if ! have_docker; then
    handle_missing "trivy (container image)" "running Docker daemon required for --image"
    return
  fi

  local image_tag="goroute/ai-gateway:security-scan"
  local trivyignore_file="${TMP_DIR}/trivyignore"

  echo "==> [security-pr] Building container image (${image_tag})..."
  if ! docker build -f deployments/Dockerfile -t "${image_tag}" .; then
    record "trivy (container image)" "FAIL" "docker build failed"
    return
  fi

  echo "==> [security-pr] Materializing non-expired Trivy exceptions..."
  if ! bash "${ROOT}/scripts/materialize-trivyignore.sh" .github/security-exceptions.yml "${trivyignore_file}"; then
    record "trivy (container image)" "FAIL" "materialize-trivyignore.sh failed (expired or malformed exception)"
    return
  fi

  echo "==> [security-pr] Scanning ${image_tag} for HIGH/CRITICAL CVEs (Trivy)..."
  if command -v trivy >/dev/null 2>&1; then
    if trivy image --severity HIGH,CRITICAL --ignore-unfixed --exit-code 1 --ignorefile "${trivyignore_file}" "${image_tag}"; then
      record "trivy (container image)" "PASS" "0 unfixed-excluded HIGH/CRITICAL CVEs (native)"
    else
      record "trivy (container image)" "FAIL" "HIGH/CRITICAL CVEs detected (native)"
    fi
  else
    if docker run --rm \
        -v /var/run/docker.sock:/var/run/docker.sock \
        -v "${trivyignore_file}:/trivyignore:ro" \
        "${TRIVY_IMAGE}" \
        image --severity HIGH,CRITICAL --ignore-unfixed --exit-code 1 --ignorefile /trivyignore "${image_tag}"; then
      record "trivy (container image)" "PASS" "0 unfixed-excluded HIGH/CRITICAL CVEs (docker)"
    else
      record "trivy (container image)" "FAIL" "HIGH/CRITICAL CVEs detected (docker)"
    fi
  fi
}

run_gitleaks
run_semgrep
run_govulncheck
run_gosec
run_npm_audit
if [ "${RUN_IMAGE}" -eq 1 ]; then
  run_image_scan
fi

echo ""
echo "======================================================================"
echo "  GoRoute Pre-PR Security Scan Summary"
echo "======================================================================"
i=0
while [ "${i}" -lt "${#CHECK_NAMES[@]}" ]; do
  printf "  %-6s  %-28s  %s\n" "${CHECK_STATUSES[$i]}" "${CHECK_NAMES[$i]}" "${CHECK_DETAILS[$i]}"
  i=$((i + 1))
done
echo "======================================================================"

if [ "${BLOCKING_FAILURES}" -gt 0 ]; then
  echo "FAILED: ${BLOCKING_FAILURES} blocking security check(s) failed." >&2
  exit 1
fi

echo "PASSED: All blocking security checks succeeded."
