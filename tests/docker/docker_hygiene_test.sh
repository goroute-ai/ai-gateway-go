#!/usr/bin/env bash
# Docker supply-chain hygiene contract tests for issue #260 (P1-26(8)).
#
# Verifies:
#   - .dockerignore exists, excludes VCS/secrets/temp/build artifacts, and keeps
#     internal/ui/dist/ in the build context (it is embedded via //go:embed).
#   - Every deployments/Dockerfile FROM is pinned to a multi-arch @sha256 digest.
#   - The builder forbids live toolchain downloads (GOTOOLCHAIN=local, CGO_ENABLED=0).
#   - release.yml attests dist/checksums.txt alongside the release archives.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

DOCKERIGNORE=".dockerignore"
DOCKERFILE="deployments/Dockerfile"
RELEASE=".github/workflows/release.yml"

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

pass() {
  echo "ok - $*"
}

require_file() {
  [ -f "$1" ] || fail "missing required file: $1"
}

require_line() {
  local file="$1" line="$2" label="$3"
  grep -Fxq -- "$line" "$file" || fail "$file: missing $label (expected exact line: $line)"
  pass "$file: $label"
}

require_regex() {
  local file="$1" pattern="$2" label="$3"
  grep -Eq -- "$pattern" "$file" || fail "$file: missing $label (pattern: $pattern)"
  pass "$file: $label"
}

echo "==> Checking .dockerignore"
require_file "$DOCKERIGNORE"
for line in \
  ".git" \
  ".github" \
  ".agents" \
  ".tmp" \
  ".kilo" \
  ".env" \
  ".env.*" \
  "*.pem" \
  "*.key" \
  "bin/" \
  "dist/" \
  "web/node_modules/" \
  "tests/ui-e2e/node_modules/" \
  "tests/prod-docker/node_modules/" \
  "coverage*.out"; do
  require_line "$DOCKERIGNORE" "$line" "exclusion for $line"
done

# internal/ui/dist must remain in the build context; reject broad rules that
# would swallow it and require explicit re-inclusion after the exclusions.
if grep -Eq '^(internal/ui/dist/?|\*\*/dist/?|internal|\*\*)$' "$DOCKERIGNORE"; then
  fail "$DOCKERIGNORE contains a broad rule that would exclude internal/ui/dist from the build context"
fi
require_line "$DOCKERIGNORE" "!internal/ui/dist/" "re-inclusion of internal/ui/dist/"
require_line "$DOCKERIGNORE" "!internal/ui/dist/**" "re-inclusion of internal/ui/dist children"

echo "==> Checking deployments/Dockerfile base image pinning"
require_file "$DOCKERFILE"
FROM_COUNT=0
while IFS= read -r line; do
  FROM_COUNT=$((FROM_COUNT + 1))
  printf '%s\n' "$line" | grep -Eq '@sha256:[0-9a-f]{64}([[:space:]]|$)' \
    || fail "$DOCKERFILE has an unpinned FROM line: $line"
  pass "$DOCKERFILE: pinned FROM line #$FROM_COUNT"
done < <(grep -iE '^FROM[[:space:]]' "$DOCKERFILE")
[ "$FROM_COUNT" -ge 2 ] || fail "$DOCKERFILE must contain builder and runtime FROM stages"

require_regex "$DOCKERFILE" 'golang:1\.26-alpine@sha256:[0-9a-f]{64}' "digest-pinned golang:1.26-alpine builder"
require_regex "$DOCKERFILE" 'gcr\.io/distroless/static-debian12:nonroot@sha256:[0-9a-f]{64}' "digest-pinned distroless runtime"
require_regex "$DOCKERFILE" '(^|[[:space:]])GOTOOLCHAIN=local([[:space:]]|$)' "GOTOOLCHAIN=local builder env"
require_regex "$DOCKERFILE" '(^|[[:space:]])CGO_ENABLED=0([[:space:]]|$)' "CGO_ENABLED=0 builder env"
if grep -Eq 'GOTOOLCHAIN=auto' "$DOCKERFILE"; then
  fail "$DOCKERFILE still allows GOTOOLCHAIN=auto (live toolchain downloads during build)"
fi
pass "$DOCKERFILE: GOTOOLCHAIN=auto is absent"

echo "==> Checking release provenance attestation covers checksums.txt"
require_file "$RELEASE"
ATTEST_BLOCK="$(awk '
  /^      - name: Generate Artifact Build Provenance Attestations/ { inblock = 1; next }
  inblock && /^      - name: / { exit }
  inblock { print }
' "$RELEASE")"
[ -n "$ATTEST_BLOCK" ] || fail "$RELEASE: provenance attestation step not found"
printf '%s\n' "$ATTEST_BLOCK" | grep -Fq 'actions/attest-build-provenance' \
  || fail "$RELEASE: attestation step does not use actions/attest-build-provenance"
printf '%s\n' "$ATTEST_BLOCK" | grep -Eq '^[[:space:]]*dist/checksums\.txt[[:space:]]*$' \
  || fail "$RELEASE: attestation subject-path does not include dist/checksums.txt"
printf '%s\n' "$ATTEST_BLOCK" | grep -Fq 'dist/*.tar.gz' \
  || fail "$RELEASE: attestation no longer covers dist/*.tar.gz release archives"
pass "$RELEASE: attestation covers checksums.txt and release archives"

echo "PASS: Docker supply-chain hygiene checks succeeded."
