#!/usr/bin/env bash
# Release gate contract tests for issue #258.
#
# Verifies that release.yml and docker-publish.yml verify the exact requested
# ref through the reusable ci.yml workflow, default manual dispatches to a safe
# dry-run, and keep every GitHub Action pinned to a full 40-character SHA.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

CI=".github/workflows/ci.yml"
RELEASE=".github/workflows/release.yml"
DOCKER=".github/workflows/docker-publish.yml"
MAKEFILE="Makefile"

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
  local file="$1" pattern="$2" label="$3"
  grep -Fq -- "$pattern" "$file" || fail "$file: missing $label (expected: $pattern)"
  pass "$file: $label"
}

require_regex() {
  local file="$1" pattern="$2" label="$3"
  grep -Eq -- "$pattern" "$file" || fail "$file: missing $label (pattern: $pattern)"
  pass "$file: $label"
}

check_pinned_actions() {
  local file="$1" bad=0 ref sha uses_file
  uses_file="$(mktemp)"
  grep -iE '^[[:space:]]*(-[[:space:]]+)?uses:' "$file" > "$uses_file" || true
  while IFS= read -r line; do
    ref="$(printf '%s\n' "$line" | sed -E 's/^[[:space:]]*(-[[:space:]]+)?uses:[[:space:]]*//; s/[[:space:]]+#.*$//; s/[[:space:]]*$//')"
    case "$ref" in
      ""|./*) continue ;;
      docker://*) continue ;;
    esac
    sha="${ref##*@}"
    if [ "${#sha}" -ne 40 ]; then
      echo "FAIL: $file has a non-SHA-pinned action reference: $ref" >&2
      bad=1
    else
      case "$sha" in
        *[!0-9a-f]*)
          echo "FAIL: $file has a non-SHA-pinned action reference: $ref" >&2
          bad=1
          ;;
      esac
    fi
  done < "$uses_file"
  rm -f "$uses_file"
  [ "$bad" -eq 0 ] || fail "$file: every action must be pinned to a full 40-character commit SHA"
  pass "$file: all action references pinned to 40-character commit SHAs"
}

check_publish_dry_run_default() {
  local file="$1"
  awk '
    /^      publish:$/ { inpublish=1; next }
    inpublish && /^      [A-Za-z_]+:/ { inpublish=0 }
    inpublish && /^        default: false$/ { found=1 }
    END { exit(found ? 0 : 1) }
  ' "$file" || fail "$file: workflow_dispatch.publish must default to false"
  pass "$file: workflow_dispatch.publish defaults to false"
}

for file in "$CI" "$RELEASE" "$DOCKER" "$MAKEFILE"; do
  require_file "$file"
done

# --- Reusable CI -----------------------------------------------------------
require_line "$CI" "workflow_call:" "exposes workflow_call"
require_line "$CI" "ref:" "declares a reusable ref input"
# shellcheck disable=SC2016 # literal GitHub Expression
require_line "$CI" 'ref: ${{ inputs.ref || github.ref }}' "checks out the requested reusable ref"
require_line "$CI" "helm-lint:" "declares the helm-lint job"
require_line "$CI" "tests/release/release_gate_test.sh" "runs release gate contract tests in CI"
require_line "$CI" "tests/docker/docker_hygiene_test.sh" "runs Docker hygiene contract tests in CI"
require_line "$CI" "tests/release/helm_security_test.sh" "runs Helm security assertions"
require_line "$CI" "ci-required:" "declares the aggregate ci-required gate job"
require_line "$CI" "-version" "smoke-tests the container version"
require_line "$CI" "/healthz" "smoke-tests the container health endpoint"
require_line "$CI" "load: true" "loads the CI image for the smoke test"

# --- release.yml -----------------------------------------------------------
require_line "$RELEASE" "needs: [verify]" "gates release jobs on verify"
require_line "$RELEASE" "uses: ./.github/workflows/ci.yml" "verifies through reusable ci.yml"
require_line "$RELEASE" "secrets: inherit" "passes secrets to reusable CI"
require_line "$RELEASE" "tag:" "declares the release tag input"
require_regex "$RELEASE" '^        required: true$' "marks the release tag input required"
require_line "$RELEASE" 'git rev-parse HEAD' "derives COMMIT from the checked-out ref"
# shellcheck disable=SC2016 # literal shell variable in the workflow snippet
require_line "$RELEASE" 'git rev-list -n 1 "${TAG}"' "resolves the tag commit"
require_line "$RELEASE" 'internal/openapi/' "checks all generated OpenAPI artifacts"
require_line "$RELEASE" 'internal/mcp/spec/' "checks generated MCP artifacts"
require_line "$RELEASE" 'internal/ui/dist/' "checks embedded UI artifacts"
require_line "$RELEASE" "github.event_name == 'push' || inputs.publish == true" "gates external release side effects"
check_publish_dry_run_default "$RELEASE"

# --- docker-publish.yml ----------------------------------------------------
require_line "$DOCKER" "needs: [verify]" "gates Docker publishing on verify"
require_line "$DOCKER" "uses: ./.github/workflows/ci.yml" "verifies through reusable ci.yml"
require_line "$DOCKER" "secrets: inherit" "passes secrets to reusable CI"
# shellcheck disable=SC2016 # literal GitHub Expression and quoted 'push' event name
require_line "$DOCKER" 'push: ${{ github.event_name == '\''push'\'' || inputs.publish == true }}' "only pushes on tag or explicit publish"
require_line "$DOCKER" "inputs.publish == true" "gates Cosign/Docker Hub side effects"
check_publish_dry_run_default "$DOCKER"

# --- Makefile --------------------------------------------------------------
require_regex "$MAKEFILE" '^release-check:.*test-e2e-strict' "release-check requires strict non-skippable E2E"
require_line "$MAKEFILE" "release-gate-test:" "exposes the read-only release gate target"
require_line "$MAKEFILE" "tests/docker/docker_hygiene_test.sh" "release-gate-test runs Docker hygiene checks"

# --- Action pinning --------------------------------------------------------
for file in "$CI" "$RELEASE" "$DOCKER" .github/workflows/codeql.yml .github/workflows/dependency-security.yml; do
  require_file "$file"
  check_pinned_actions "$file"
done

echo "All release gate contract tests passed."
