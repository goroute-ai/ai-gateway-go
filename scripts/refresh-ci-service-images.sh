#!/usr/bin/env bash
# Resolves fresh multi-arch OCI index digests for CI service containers
# (postgres:16-alpine, redis:8-alpine in .github/workflows/ci.yml) and pinned
# security tool containers (semgrep/semgrep, aquasec/trivy in
# scripts/security-tools.env).
#
# Usage:
#   scripts/refresh-ci-service-images.sh          # resolve and update files
#   scripts/refresh-ci-service-images.sh --check  # resolve and print only (no edits)
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CI_WORKFLOW="${ROOT}/.github/workflows/ci.yml"
TOOLS_ENV="${ROOT}/scripts/security-tools.env"
CHECK_ONLY=0
if [ "${1:-}" = "--check" ]; then
  CHECK_ONLY=1
fi

# shellcheck source=scripts/security-tools.env
source "${TOOLS_ENV}"

resolve_digest() {
  local repo="$1" tag="$2" digest="" full_repo=""

  case "${repo}" in
    */*) full_repo="${repo}" ;;
    *) full_repo="library/${repo}" ;;
  esac

  # Prefer docker buildx imagetools inspect when a working daemon is available.
  if command -v docker >/dev/null 2>&1; then
    digest="$(docker buildx imagetools inspect "${repo}:${tag}" 2>/dev/null \
      | awk '/^Digest:[[:space:]]+sha256:/ { print $2; exit }' || true)"
  fi

  # Fallback to Docker Hub OCI Registry v2 API (no local daemon required).
  if [ -z "${digest}" ]; then
    local token
    token="$(curl -fsSL "https://auth.docker.io/token?service=registry.docker.io&scope=repository:${full_repo}:pull" \
      | jq -r '.token')"
    digest="$(curl -fsSI \
      -H "Authorization: Bearer ${token}" \
      -H "Accept: application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json" \
      "https://registry-1.docker.io/v2/${full_repo}/manifests/${tag}" \
      | awk -F': ' 'tolower($1)=="docker-content-digest" { gsub(/\r/, "", $2); print $2; exit }')"
  fi

  if ! grep -Eq '^sha256:[0-9a-f]{64}$' <<< "${digest}"; then
    echo "ERROR: failed to resolve valid OCI index digest for ${repo}:${tag} (got: '${digest}')" >&2
    exit 1
  fi
  printf '%s' "${digest}"
}

PG_DIGEST="$(resolve_digest postgres 16-alpine)"
REDIS_DIGEST="$(resolve_digest redis 8-alpine)"
SEMGREP_DIGEST="$(resolve_digest semgrep/semgrep "${SEMGREP_VERSION}")"
TRIVY_DIGEST="$(resolve_digest aquasec/trivy "${TRIVY_VERSION}")"
TODAY="$(date -u +%Y-%m-%d)"

echo "postgres:16-alpine              -> ${PG_DIGEST}"
echo "redis:8-alpine                  -> ${REDIS_DIGEST}"
echo "semgrep/semgrep:${SEMGREP_VERSION} -> ${SEMGREP_DIGEST}"
echo "aquasec/trivy:${TRIVY_VERSION}            -> ${TRIVY_DIGEST}"

if [ "${CHECK_ONLY}" -eq 1 ]; then
  exit 0
fi

TMP_CI="$(mktemp)"
TMP_ENV="$(mktemp)"
trap 'rm -f "${TMP_CI}" "${TMP_ENV}"' EXIT

awk -v pg="${PG_DIGEST}" -v rd="${REDIS_DIGEST}" -v today="${TODAY}" -v ci_path="${CI_WORKFLOW}" '
{
  if (expect == "pg" && $0 ~ /^[[:space:]]+image: postgres:16-alpine@sha256:[0-9a-f]+$/ && match($0, /sha256:[0-9a-f]+$/) && RLENGTH == 71) {
    sub(/sha256:[0-9a-f]+$/, pg)
    pg_count++
    expect = ""
    print
    next
  }
  if (expect == "rd" && $0 ~ /^[[:space:]]+image: redis:8-alpine@sha256:[0-9a-f]+$/ && match($0, /sha256:[0-9a-f]+$/) && RLENGTH == 71) {
    sub(/sha256:[0-9a-f]+$/, rd)
    redis_count++
    expect = ""
    print
    next
  }
  expect = ""
  if ($0 ~ /# Resolved from postgres:16-alpine on [0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9] \(refresh quarterly via scripts\/refresh-ci-service-images\.sh\)/) {
    sub(/[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]/, today)
    expect = "pg"
  } else if ($0 ~ /# Resolved from redis:8-alpine on [0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9] \(refresh quarterly via scripts\/refresh-ci-service-images\.sh\)/) {
    sub(/[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]/, today)
    expect = "rd"
  }
  print
}
END {
  if (pg_count < 2 || redis_count < 2) {
    printf "ERROR: expected >=2 replacements each in %s (got postgres=%d, redis=%d)\n", ci_path, pg_count + 0, redis_count + 0 > "/dev/stderr"
    exit 1
  }
  printf "Updated %s (%d postgres pins, %d redis pins) for %s.\n", ci_path, pg_count, redis_count, today > "/dev/stderr"
}
' "${CI_WORKFLOW}" > "${TMP_CI}"

awk -v sg_ver="${SEMGREP_VERSION}" -v sg="${SEMGREP_DIGEST}" -v tv_ver="${TRIVY_VERSION}" -v tv="${TRIVY_DIGEST}" -v today="${TODAY}" -v env_path="${TOOLS_ENV}" '
{
  if ($0 ~ /^# Resolved from semgrep\/semgrep:[^ ]+ on [0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9] \(refresh quarterly via scripts\/refresh-ci-service-images\.sh\)$/) {
    print "# Resolved from semgrep/semgrep:" sg_ver " on " today " (refresh quarterly via scripts/refresh-ci-service-images.sh)"
    next
  }
  if ($0 ~ /^SEMGREP_IMAGE="semgrep\/semgrep:[^@]+@sha256:[0-9a-f]+"$/ && match($0, /sha256:[0-9a-f]+/) && RLENGTH == 71) {
    print "SEMGREP_IMAGE=\"semgrep/semgrep:" sg_ver "@" sg "\""
    sg_count++
    next
  }
  if ($0 ~ /^# Resolved from aquasec\/trivy:[^ ]+ on [0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9] \(refresh quarterly via scripts\/refresh-ci-service-images\.sh\)$/) {
    print "# Resolved from aquasec/trivy:" tv_ver " on " today " (refresh quarterly via scripts/refresh-ci-service-images.sh)"
    next
  }
  if ($0 ~ /^TRIVY_IMAGE="aquasec\/trivy:[^@]+@sha256:[0-9a-f]+"$/ && match($0, /sha256:[0-9a-f]+/) && RLENGTH == 71) {
    print "TRIVY_IMAGE=\"aquasec/trivy:" tv_ver "@" tv "\""
    tv_count++
    next
  }
  print
}
END {
  if (sg_count != 1 || tv_count != 1) {
    printf "ERROR: expected 1 replacement each in %s (got semgrep=%d, trivy=%d)\n", env_path, sg_count + 0, tv_count + 0 > "/dev/stderr"
    exit 1
  }
  printf "Updated %s (%d semgrep pin, %d trivy pin) for %s.\n", env_path, sg_count, tv_count, today > "/dev/stderr"
}
' "${TOOLS_ENV}" > "${TMP_ENV}"

mv "${TMP_CI}" "${CI_WORKFLOW}"
mv "${TMP_ENV}" "${TOOLS_ENV}"
