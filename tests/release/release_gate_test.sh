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

forbid_line() {
  local file="$1" pattern="$2" label="$3"
  if grep -Fq -- "$pattern" "$file"; then
    fail "$file: forbidden $label found ($pattern)"
  fi
  pass "$file: does not contain $label"
}

forbid_regex() {
  local file="$1" pattern="$2" label="$3"
  if grep -Eq -- "$pattern" "$file"; then
    fail "$file: forbidden $label found (pattern: $pattern)"
  fi
  pass "$file: does not contain $label"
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

check_persist_credentials_false() {
  local file="$1" checkouts persist_false
  checkouts="$(grep -Ec 'uses:[[:space:]]*actions/checkout@' "$file" || true)"
  persist_false="$(grep -Ec '^[[:space:]]*persist-credentials:[[:space:]]*false[[:space:]]*$' "$file" || true)"
  if [ "$checkouts" -gt 0 ] && [ "$persist_false" -lt "$checkouts" ]; then
    fail "$file: every actions/checkout must set persist-credentials: false (checkouts=${checkouts}, persist-credentials:false=${persist_false})"
  fi
  pass "$file: all ${checkouts} actions/checkout step(s) set persist-credentials: false"
}

check_job_timeouts() {
  local file="$1" runs_on timeouts
  runs_on="$(grep -Ec '^[[:space:]]{4}runs-on:' "$file" || true)"
  timeouts="$(grep -Ec '^[[:space:]]{4}timeout-minutes:' "$file" || true)"
  if [ "$runs_on" -gt 0 ] && [ "$timeouts" -lt "$runs_on" ]; then
    fail "$file: every runs-on job must declare timeout-minutes (jobs=${runs_on}, timeouts=${timeouts})"
  fi
  pass "$file: all ${runs_on} runner job(s) declare timeout-minutes"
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
require_line "$CI" "Semgrep" "runs Semgrep OSS SAST in CI"
require_line "$CI" "scripts/security-tools.env" "sources pinned security scanner versions"
require_line "$CI" ".gosec-baseline" "loads narrow gosec baseline from .gosec-baseline"
require_line "$CI" "scripts/check-release-tag-not-retracted.sh" "triggers CI checks when release tag retraction guard changes"
forbid_line "$CI" ".github/codeql" "stale .github/codeql path classifier"
forbid_line "$CI" ".github/dependabot.yml" "stale .github/dependabot.yml path classifier"
awk '
  /^  ci-required:$/ { in_job=1; next }
  in_job && /^  [A-Za-z0-9_-]+:$/ { in_job=0 }
  in_job && /^    needs:$/ { in_needs=1; next }
  in_needs && /^    [A-Za-z0-9_-]+:/ { in_needs=0 }
  in_needs && /^[[:space:]]*-[[:space:]]+security-scan[[:space:]]*$/ { found=1 }
  END { exit(found ? 0 : 1) }
' "$CI" || fail "$CI: ci-required.needs must include security-scan"
pass "$CI: ci-required.needs includes security-scan"
require_line "$CI" "internal/openapi/" "checks all generated OpenAPI artifacts"
require_line "$CI" "internal/mcp/spec/" "checks generated MCP artifacts"
require_line "$CI" "internal/ui/dist" "checks embedded UI dist parity"
require_line "$CI" "-version" "smoke-tests the container version"
require_line "$CI" "/healthz" "smoke-tests the container health endpoint"
require_line "$CI" "127.0.0.1:18080:8080" "binds container smoke test strictly to loopback"
require_line "$CI" "load: true" "loads the CI image for the smoke test"
require_regex "$CI" 'image: postgres:16-alpine@sha256:[0-9a-f]{64}' "digest-pinned postgres:16-alpine CI service"
require_regex "$CI" 'image: redis:8-alpine@sha256:[0-9a-f]{64}' "digest-pinned redis:8-alpine CI service"
forbid_regex "$CI" 'image: (postgres:16-alpine|redis:8-alpine)[[:space:]]*$' "unpinned floating CI service image tag"

# --- release.yml -----------------------------------------------------------
require_line "$RELEASE" "needs: [verify]" "gates release jobs on verify"
require_line "$RELEASE" "uses: ./.github/workflows/ci.yml" "verifies through reusable ci.yml"
require_line "$RELEASE" "uses: ./.github/workflows/docker-publish.yml" "delegates image signing & publishing to reusable docker-publish.yml"
forbid_line "$RELEASE" "secrets: inherit" "broad secrets: inherit"
require_line "$RELEASE" "DOCKERHUB_USERNAME:" "passes DOCKERHUB_USERNAME explicitly to docker-publish.yml"
require_line "$RELEASE" "DOCKERHUB_TOKEN:" "passes DOCKERHUB_TOKEN explicitly to docker-publish.yml"
require_line "$RELEASE" "environment: release" "protects release publishing behind the release environment"
require_line "$RELEASE" "tag:" "declares the release tag input"
require_regex "$RELEASE" '^        required: true$' "marks the release tag input required"
require_line "$RELEASE" 'git rev-parse HEAD' "derives COMMIT from the checked-out ref"
# shellcheck disable=SC2016 # literal shell variable in the workflow snippet
require_line "$RELEASE" 'git rev-list -n 1 "${TAG}"' "resolves the tag commit"
require_line "$RELEASE" "github.event_name == 'push' || inputs.publish == true" "gates external release side effects"
forbid_regex "$RELEASE" 'https://[^[:space:]]+@github\.com' "embedded credential in GitHub clone URL"
require_line "$RELEASE" 'http.extraheader="AUTHORIZATION: basic ${AUTH}"' "uses HTTP extraheader auth for Homebrew tap git operations"
require_line "$RELEASE" 'GH_REPO: ${{ github.repository }}' "sets GH_REPO for checkout-free gh release commands"
require_line "$RELEASE" "'!v1.24.2'" "excludes self-retracted tombstone tag v1.24.2 from push release triggers"
require_line "$RELEASE" "scripts/check-release-tag-not-retracted.sh --forbid-local-replace" "rejects retracted tags and local replaces in build-assets"
check_publish_dry_run_default "$RELEASE"

# --- docker-publish.yml ----------------------------------------------------
require_line "$DOCKER" "workflow_call:" "exposes reusable workflow_call trigger"
forbid_line "$DOCKER" "workflow_dispatch:" "independent workflow_dispatch trigger"
forbid_regex "$DOCKER" '^  push:' "independent push tag trigger"
forbid_line "$DOCKER" "secrets: inherit" "broad secrets: inherit"
require_line "$DOCKER" "environment: release" "protects container push/signing behind the release environment"
require_line "$DOCKER" "cosign sign --yes" "keeps Cosign OIDC keyless signing in docker-publish.yml"
require_line "$DOCKER" 'git rev-parse HEAD' "derives COMMIT from the checked-out ref"
# shellcheck disable=SC2016 # literal shell variable in the workflow snippet
require_line "$DOCKER" 'git rev-list -n 1 "${TAG}"' "resolves the tag commit"
require_line "$DOCKER" "scripts/check-release-tag-not-retracted.sh --forbid-local-replace" "rejects retracted tags and local replaces in container builds"
DOCKER_RETRACT_GUARD_COUNT="$(grep -Fc "scripts/check-release-tag-not-retracted.sh --forbid-local-replace" "$DOCKER" || true)"
[ "$DOCKER_RETRACT_GUARD_COUNT" -eq 2 ] || fail "$DOCKER: expected scripts/check-release-tag-not-retracted.sh --forbid-local-replace in both build-dry-run and build-and-push jobs (found ${DOCKER_RETRACT_GUARD_COUNT})"
pass "$DOCKER: rejects retracted release tags and local replaces in both build-dry-run and build-and-push jobs"
check_publish_dry_run_default "$DOCKER"

# --- Makefile --------------------------------------------------------------
require_regex "$MAKEFILE" '^release-check:.*test-e2e-strict' "release-check requires strict non-skippable E2E"
require_line "$MAKEFILE" "release-gate-test:" "exposes the read-only release gate target"
require_line "$MAKEFILE" "security-pr:" "exposes the unified pre-PR security scan target"
require_line "$MAKEFILE" "tests/docker/docker_hygiene_test.sh" "release-gate-test runs Docker hygiene checks"

# --- Security tooling & Semgrep gate ---------------------------------------
for file in \
  scripts/security-tools.env \
  scripts/security-scan.sh \
  scripts/refresh-ci-service-images.sh \
  .githooks/pre-commit \
  .gosec-baseline \
  .semgrep.yml \
  .semgrepignore; do
  require_file "$file"
done
[ -x .githooks/pre-commit ] || fail ".githooks/pre-commit must be executable"
bash -n scripts/security-tools.env || fail "scripts/security-tools.env syntax error"
bash -n scripts/security-scan.sh || fail "scripts/security-scan.sh syntax error"
bash -n scripts/refresh-ci-service-images.sh || fail "scripts/refresh-ci-service-images.sh syntax error"
bash -n .githooks/pre-commit || fail ".githooks/pre-commit syntax error"
require_regex "scripts/security-tools.env" '^SEMGREP_IMAGE="semgrep/semgrep:[^@]+@sha256:[0-9a-f]{64}"$' "digest-pinned SEMGREP_IMAGE"
require_regex "scripts/security-tools.env" '^TRIVY_IMAGE="aquasec/trivy:[^@]+@sha256:[0-9a-f]{64}"$' "digest-pinned TRIVY_IMAGE"
require_line ".github/workflows/dependency-security.yml" "scripts/security-tools.env" "sources pinned govulncheck version"

# Enforce zero package-wide wildcards in .gosec-baseline.
GOSEC_ENTRIES="$(grep -vE '^[[:space:]]*(#|$)' .gosec-baseline || true)"
[ -n "$GOSEC_ENTRIES" ] || fail ".gosec-baseline must not be empty"
BAD_GOSEC="$(printf '%s\n' "$GOSEC_ENTRIES" | grep -vE '^[^:*?[:space:]]+\.go:G[0-9]+(,G[0-9]+)*$' || true)"
if [ -n "$BAD_GOSEC" ]; then
  fail ".gosec-baseline contains invalid or wildcard entries: $BAD_GOSEC"
fi
pass ".gosec-baseline: narrow file:rule entries verified (zero wildcards)"

# CodeQL workflow and custom extension must stay removed (replaced by Semgrep OSS).
[ ! -e .github/workflows/codeql.yml ] || fail ".github/workflows/codeql.yml must not exist (replaced by Semgrep OSS)"
[ ! -e .github/codeql ] || fail ".github/codeql must not exist (replaced by .semgrep.yml)"
pass "legacy CodeQL workflow and extensions are absent"

# Automated Dependabot version-update config must stay removed.
[ ! -e .github/dependabot.yml ] || fail ".github/dependabot.yml must not exist (automated Dependabot PRs retired)"
pass "automated Dependabot version-update config is absent"

# --- Action pinning, checkout hygiene & job timeouts -----------------------
for file in "$CI" "$RELEASE" "$DOCKER" .github/workflows/dependency-security.yml; do
  require_file "$file"
  check_pinned_actions "$file"
  check_persist_credentials_false "$file"
  check_job_timeouts "$file"
done

# --- Trivy security-exception materializer ---------------------------------
require_file "scripts/materialize-trivyignore.sh"
bash -n scripts/materialize-trivyignore.sh || fail "scripts/materialize-trivyignore.sh syntax error"
TRIVY_TMP="$(mktemp -d)"
trap 'rm -rf "$TRIVY_TMP"' EXIT

printf 'exceptions: []\n' > "$TRIVY_TMP/empty.yml"
bash scripts/materialize-trivyignore.sh "$TRIVY_TMP/empty.yml" "$TRIVY_TMP/empty.out"
[ ! -s "$TRIVY_TMP/empty.out" ] || fail "materialize-trivyignore.sh: expected empty output for empty exceptions"

cat > "$TRIVY_TMP/valid.yml" <<'EOF'
exceptions:
  - id: CVE-2099-0001
    reason: temporary test waiver
    expires: 2099-12-31
EOF
bash scripts/materialize-trivyignore.sh "$TRIVY_TMP/valid.yml" "$TRIVY_TMP/valid.out"
[ "$(cat "$TRIVY_TMP/valid.out")" = "CVE-2099-0001" ] || fail "materialize-trivyignore.sh: expected CVE-2099-0001"

cat > "$TRIVY_TMP/expired.yml" <<'EOF'
exceptions:
  - id: CVE-2020-0001
    reason: expired waiver
    expires: 2020-01-01
EOF
if bash scripts/materialize-trivyignore.sh "$TRIVY_TMP/expired.yml" "$TRIVY_TMP/expired.out" 2>/dev/null; then
  fail "materialize-trivyignore.sh: expected non-zero exit on expired exception"
fi

cat > "$TRIVY_TMP/missing.yml" <<'EOF'
exceptions:
  - id: CVE-2099-0002
    reason: missing expiry date
EOF
if bash scripts/materialize-trivyignore.sh "$TRIVY_TMP/missing.yml" "$TRIVY_TMP/missing.out" 2>/dev/null; then
  fail "materialize-trivyignore.sh: expected non-zero exit on missing expires field"
fi

cat > "$TRIVY_TMP/empty-id.yml" <<'EOF'
exceptions:
  - id: ""
    reason: blank id
    expires: 2099-12-31
EOF
if bash scripts/materialize-trivyignore.sh "$TRIVY_TMP/empty-id.yml" "$TRIVY_TMP/empty-id.out" 2>/dev/null; then
  fail "materialize-trivyignore.sh: expected non-zero exit on empty id"
fi
pass "scripts/materialize-trivyignore.sh: empty, active, expired, missing-expires, and empty-id cases verified"

# --- Retracted release tag guard -------------------------------------------
require_file "scripts/check-release-tag-not-retracted.sh"
[ -x scripts/check-release-tag-not-retracted.sh ] || fail "scripts/check-release-tag-not-retracted.sh must be executable"
bash -n scripts/check-release-tag-not-retracted.sh || fail "scripts/check-release-tag-not-retracted.sh syntax error"

for active_tag in v0.6.0 v0.7.0 v0.7.0-rc.1 v1.0.0-rc.1 v1.25.0 v2.0.0; do
  bash scripts/check-release-tag-not-retracted.sh "$active_tag" go.mod >/dev/null \
    || fail "check-release-tag-not-retracted.sh: expected active tag ${active_tag} to pass"
done
for retracted_tag in v1.0.0 v1.8.0 v1.24.1 v1.24.2; do
  if bash scripts/check-release-tag-not-retracted.sh "$retracted_tag" go.mod >/dev/null 2>&1; then
    fail "check-release-tag-not-retracted.sh: expected retracted tag ${retracted_tag} to fail"
  fi
done
for bad_tag in "" "latest" "not-a-tag" "v00.6.0" "v0.6.0-01" "v0.6.0-a..b"; do
  if bash scripts/check-release-tag-not-retracted.sh "$bad_tag" go.mod >/dev/null 2>&1; then
    fail "check-release-tag-not-retracted.sh: expected invalid tag '${bad_tag}' to fail"
  fi
done
if bash scripts/check-release-tag-not-retracted.sh "v0.6.0" "${TRIVY_TMP}/missing-go.mod" >/dev/null 2>&1; then
  fail "check-release-tag-not-retracted.sh: expected missing go.mod to fail closed"
fi
cat > "$TRIVY_TMP/inline-retract.mod" <<'EOF'
module example.com/test

go 1.26.0

retract v1.0.0 // accidental single tag
retract[v1.1.0, v1.2.0] // no-space interval
retract (v1.3.0) // single-line parens
EOF
if bash scripts/check-release-tag-not-retracted.sh "v1.0.0" "$TRIVY_TMP/inline-retract.mod" >/dev/null 2>&1; then
  fail "check-release-tag-not-retracted.sh: expected single-line retract v1.0.0 to fail"
fi
if bash scripts/check-release-tag-not-retracted.sh "v1.1.5" "$TRIVY_TMP/inline-retract.mod" >/dev/null 2>&1; then
  fail "check-release-tag-not-retracted.sh: expected no-space retract[v1.1.0, v1.2.0] to reject v1.1.5"
fi
if bash scripts/check-release-tag-not-retracted.sh "v1.3.0" "$TRIVY_TMP/inline-retract.mod" >/dev/null 2>&1; then
  fail "check-release-tag-not-retracted.sh: expected single-line retract (v1.3.0) to fail"
fi
bash scripts/check-release-tag-not-retracted.sh "v1.2.1" "$TRIVY_TMP/inline-retract.mod" >/dev/null \
  || fail "check-release-tag-not-retracted.sh: expected v1.2.1 outside inline retract ranges to pass"

# Malformed/fail-closed parser cases must never pass even when target < lo.
cat > "$TRIVY_TMP/bad-hi.mod" <<'EOF'
module example.com/test
go 1.26.0
retract [v1.0.0, v1.24.bad]
EOF
if bash scripts/check-release-tag-not-retracted.sh "v0.6.0" "$TRIVY_TMP/bad-hi.mod" >/dev/null 2>&1; then
  fail "check-release-tag-not-retracted.sh: expected malformed upper bound to fail closed"
fi

cat > "$TRIVY_TMP/inverted.mod" <<'EOF'
module example.com/test
go 1.26.0
retract [v1.24.1, v1.0.0]
EOF
if bash scripts/check-release-tag-not-retracted.sh "v1.5.0" "$TRIVY_TMP/inverted.mod" >/dev/null 2>&1; then
  fail "check-release-tag-not-retracted.sh: expected inverted interval to fail closed"
fi

cat > "$TRIVY_TMP/unclosed.mod" <<'EOF'
module example.com/test
go 1.26.0
retract (
	v1.24.2
EOF
if bash scripts/check-release-tag-not-retracted.sh "v0.6.0" "$TRIVY_TMP/unclosed.mod" >/dev/null 2>&1; then
  fail "check-release-tag-not-retracted.sh: expected unclosed retract block to fail closed"
fi

cat > "$TRIVY_TMP/bad-syntax.mod" <<'EOF'
module example.com/test
go 1.26.0
retract(v1.0.0
EOF
if bash scripts/check-release-tag-not-retracted.sh "v0.6.0" "$TRIVY_TMP/bad-syntax.mod" >/dev/null 2>&1; then
  fail "check-release-tag-not-retracted.sh: expected unrecognized retract syntax to fail closed"
fi
# Submodule tags and --forbid-local-replace enforcement.
bash scripts/check-release-tag-not-retracted.sh --forbid-local-replace "pkg/gateway/client/v0.7.0" >/dev/null \
  || fail "check-release-tag-not-retracted.sh: expected pkg/gateway/client/v0.7.0 to pass with --forbid-local-replace"
if bash scripts/check-release-tag-not-retracted.sh --forbid-local-replace "v0.7.0" go.mod >/dev/null 2>&1; then
  fail "check-release-tag-not-retracted.sh: expected --forbid-local-replace to fail on root go.mod with local bootstrap replace"
fi
mkdir -p "$TRIVY_TMP/submod"
cat > "$TRIVY_TMP/submod/go.mod" <<'EOF'
module example.com/submod
go 1.26.0
retract v0.5.0
EOF
if bash scripts/check-release-tag-not-retracted.sh "sub/v0.5.0" "$TRIVY_TMP/submod/go.mod" >/dev/null 2>&1; then
  fail "check-release-tag-not-retracted.sh: expected retracted submodule tag sub/v0.5.0 to fail"
fi
for bad_subtag in "../v0.7.0" "/pkg/v0.7.0" "pkg//client/v0.7.0" "missing/mod/v0.7.0" "pkg/gateway/client/notsemver"; do
  if bash scripts/check-release-tag-not-retracted.sh "$bad_subtag" >/dev/null 2>&1; then
    fail "check-release-tag-not-retracted.sh: expected invalid submodule tag '${bad_subtag}' to fail closed"
  fi
done
cat > "$TRIVY_TMP/clean.mod" <<'EOF'
module example.com/clean
go 1.26.0
replace example.com/a => example.com/b v1.2.3
EOF
bash scripts/check-release-tag-not-retracted.sh --forbid-local-replace "v0.7.0" "$TRIVY_TMP/clean.mod" >/dev/null \
  || fail "check-release-tag-not-retracted.sh: expected remote module replace to pass --forbid-local-replace"
cat > "$TRIVY_TMP/local-single.mod" <<'EOF'
module example.com/local
go 1.26.0
replace example.com/a => ../a
EOF
if bash scripts/check-release-tag-not-retracted.sh --forbid-local-replace "v0.7.0" "$TRIVY_TMP/local-single.mod" >/dev/null 2>&1; then
  fail "check-release-tag-not-retracted.sh: expected single-line local replace to fail --forbid-local-replace"
fi
cat > "$TRIVY_TMP/local-block.mod" <<'EOF'
module example.com/local
go 1.26.0
replace (
	example.com/a => ./a
)
EOF
if bash scripts/check-release-tag-not-retracted.sh --forbid-local-replace "v0.7.0" "$TRIVY_TMP/local-block.mod" >/dev/null 2>&1; then
  fail "check-release-tag-not-retracted.sh: expected block local replace to fail --forbid-local-replace"
fi
pass "scripts/check-release-tag-not-retracted.sh: active, prerelease, retracted range, tombstone, inline/no-space, malformed/inverted/unclosed, invalid-SemVer, missing-go.mod, submodule-tag, and --forbid-local-replace cases verified"

echo "All release gate contract tests passed."
