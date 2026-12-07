#!/usr/bin/env bash
# Resolves fresh multi-arch OCI index digests for CI service container images
# (postgres:16-alpine and redis:8-alpine) and updates .github/workflows/ci.yml.
#
# Usage:
#   scripts/refresh-ci-service-images.sh          # resolve and update ci.yml
#   scripts/refresh-ci-service-images.sh --check  # resolve and print only (no edits)
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CI_WORKFLOW="${ROOT}/.github/workflows/ci.yml"
CHECK_ONLY=0
if [ "${1:-}" = "--check" ]; then
  CHECK_ONLY=1
fi

resolve_digest() {
  local repo="$1" tag="$2" digest=""

  # Prefer docker buildx imagetools inspect when a working daemon is available.
  if command -v docker >/dev/null 2>&1; then
    digest="$(docker buildx imagetools inspect "${repo}:${tag}" 2>/dev/null \
      | awk '/^Digest:[[:space:]]+sha256:/ { print $2; exit }' || true)"
  fi

  # Fallback to Docker Hub OCI Registry v2 API (no local daemon required).
  if [ -z "${digest}" ]; then
    local token
    token="$(curl -fsSL "https://auth.docker.io/token?service=registry.docker.io&scope=repository:library/${repo}:pull" \
      | jq -r '.token')"
    digest="$(curl -fsSI \
      -H "Authorization: Bearer ${token}" \
      -H "Accept: application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json" \
      "https://registry-1.docker.io/v2/library/${repo}/manifests/${tag}" \
      | awk -F': ' 'tolower($1)=="docker-content-digest" { gsub(/\r/, "", $2); print $2; exit }')"
  fi

  if ! printf '%s\n' "${digest}" | grep -Eq '^sha256:[0-9a-f]{64}$'; then
    echo "ERROR: failed to resolve valid OCI index digest for ${repo}:${tag} (got: '${digest}')" >&2
    exit 1
  fi
  printf '%s' "${digest}"
}

PG_DIGEST="$(resolve_digest postgres 16-alpine)"
REDIS_DIGEST="$(resolve_digest redis 8-alpine)"
TODAY="$(date -u +%Y-%m-%d)"

echo "postgres:16-alpine -> ${PG_DIGEST}"
echo "redis:8-alpine     -> ${REDIS_DIGEST}"

if [ "${CHECK_ONLY}" -eq 1 ]; then
  exit 0
fi

TMP_CI="$(mktemp)"
trap 'rm -f "${TMP_CI}"' EXIT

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

mv "${TMP_CI}" "${CI_WORKFLOW}"
