#!/usr/bin/env bash
# Installer security contract tests for issue #260 (P2-04).
#
# Exercises install.sh failure and success paths with a mocked `curl` on PATH so
# no live network access is required:
#   1. GitHub latest-release API failure/empty response -> non-zero exit, never v0.3.4 fallback.
#   2. checksums.txt unavailable -> non-zero exit before any archive download/extraction.
#   3. Neither sha256sum nor shasum on PATH -> non-zero exit before checksums/archive download.
#   4. Substring-only or mismatched checksums.txt entry -> non-zero exit before extraction.
#   5. Exact SHA-256 match -> archive extracts and installs cleanly.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
INSTALL="$ROOT/install.sh"
WORK="$(mktemp -d -t issue260-install-test.XXXXXX)"
cleanup() { rm -rf "$WORK"; }
trap cleanup EXIT

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

pass() {
  echo "ok - $*"
}

[ -f "$INSTALL" ] || fail "missing install.sh at $INSTALL"

# Mirror the installer's platform detection so the mocked archive name matches.
case "$(uname -s)" in
  Darwin) TARGET_OS=darwin ;;
  Linux) TARGET_OS=linux ;;
  MINGW*|MSYS*|CYGWIN*) TARGET_OS=windows ;;
  *) fail "unsupported test host OS: $(uname -s)" ;;
esac
case "$(uname -m)" in
  x86_64|amd64) TARGET_ARCH=amd64 ;;
  arm64|aarch64) TARGET_ARCH=arm64 ;;
  *) fail "unsupported test host architecture: $(uname -m)" ;;
esac

TAG="v9.9.9"
CLEAN="9.9.9"

# Build a fake release archive with the exact expected filename.
STAGE="$WORK/stage"
mkdir -p "$STAGE"
if [ "$TARGET_OS" = "windows" ]; then
  BINARY_NAME="ai-gateway.exe"
  ARCHIVE_NAME="ai-gateway_${CLEAN}_${TARGET_OS}_${TARGET_ARCH}.zip"
else
  BINARY_NAME="ai-gateway"
  ARCHIVE_NAME="ai-gateway_${CLEAN}_${TARGET_OS}_${TARGET_ARCH}.tar.gz"
fi
printf '#!/bin/sh\necho fake ai-gateway\n' > "$STAGE/$BINARY_NAME"
chmod +x "$STAGE/$BINARY_NAME"
ARCHIVE="$WORK/$ARCHIVE_NAME"
if [ "$TARGET_OS" = "windows" ]; then
  (cd "$STAGE" && zip -q "$ARCHIVE" "$BINARY_NAME")
else
  tar -czf "$ARCHIVE" -C "$STAGE" "$BINARY_NAME"
fi

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{ print $1 }'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{ print $1 }'
  else
    fail "host lacks both sha256sum and shasum; cannot build test fixtures"
  fi
}
REAL_SUM="$(sha256_of "$ARCHIVE")"

# Minimal command set shared by the sandboxed PATHs (no host /usr/bin leakage).
populate_bin() {
  local dir="$1" cmd path
  mkdir -p "$dir"
  for cmd in sh uname mktemp awk sed grep head id mkdir chmod mv rm cat cp tar; do
    if path="$(command -v "$cmd")"; then
      ln -s "$path" "$dir/$cmd"
    fi
  done
}

FULLBIN="$WORK/fullbin"
populate_bin "$FULLBIN"
if command -v sha256sum >/dev/null 2>&1; then
  ln -s "$(command -v sha256sum)" "$FULLBIN/sha256sum"
elif command -v shasum >/dev/null 2>&1; then
  ln -s "$(command -v shasum)" "$FULLBIN/shasum"
else
  fail "host lacks both sha256sum and shasum"
fi

MINBIN="$WORK/minbin"
populate_bin "$MINBIN"

# Mock curl: dispatches on URL and mode, optionally logging requested URLs.
SHIM="$WORK/shim"
mkdir -p "$SHIM"
cat > "$SHIM/curl" <<'CURL_SHIM'
#!/bin/sh
set -u
out=""
url=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    -o)
      out="$2"
      shift 2
      ;;
    -f|-s|-S|-L|-fsSL)
      shift
      ;;
    *)
      url="$1"
      shift
      ;;
  esac
done
if [ -n "${MOCK_LOG:-}" ]; then
  printf '%s\n' "$url" >> "${MOCK_LOG}"
fi
case "${url}" in
  */releases/latest)
    case "${MOCK_LATEST_MODE:-ok}" in
      ok) body="$(printf '{"tag_name": "%s"}' "${MOCK_TAG:-v9.9.9}")" ;;
      empty) body="" ;;
      *) exit 22 ;;
    esac
    if [ -n "${out}" ]; then printf '%s\n' "${body}" > "${out}"; else printf '%s\n' "${body}"; fi
    ;;
  */checksums.txt)
    case "${MOCK_CHECKSUMS_MODE:-ok}" in
      ok)
        if [ -n "${out}" ]; then cp "${MOCK_CHECKSUMS_FILE}" "${out}"; else cat "${MOCK_CHECKSUMS_FILE}"; fi
        ;;
      *) exit 22 ;;
    esac
    ;;
  */releases/download/*)
    case "${MOCK_ARCHIVE_MODE:-ok}" in
      ok)
        if [ -n "${out}" ]; then cp "${MOCK_ARCHIVE_FILE}" "${out}"; else cat "${MOCK_ARCHIVE_FILE}"; fi
        ;;
      *) exit 22 ;;
    esac
    ;;
  *) exit 22 ;;
esac
exit 0
CURL_SHIM
chmod +x "$SHIM/curl"

CURRENT_LOG="$WORK/curl.log"
MOCK_LATEST_MODE=ok
MOCK_CHECKSUMS_MODE=ok
MOCK_ARCHIVE_MODE=ok
MOCK_CHECKSUMS_FILE="$WORK/checksums.txt"
MOCK_ARCHIVE_FILE="$ARCHIVE"
MOCK_TAG="$TAG"

reset_mocks() {
  MOCK_LATEST_MODE=ok
  MOCK_CHECKSUMS_MODE=ok
  MOCK_ARCHIVE_MODE=ok
  MOCK_CHECKSUMS_FILE="$WORK/checksums.txt"
  MOCK_ARCHIVE_FILE="$ARCHIVE"
  MOCK_TAG="$TAG"
  : > "$CURRENT_LOG"
}

STATUS=0
OUTPUT=""
run_install() {
  local dest="$1" sandbox_path="$2"
  set +e
  OUTPUT="$(PATH="$SHIM:$sandbox_path" INSTALL_DIR="$dest" MOCK_LOG="$CURRENT_LOG" \
    MOCK_LATEST_MODE="$MOCK_LATEST_MODE" MOCK_CHECKSUMS_MODE="$MOCK_CHECKSUMS_MODE" \
    MOCK_ARCHIVE_MODE="$MOCK_ARCHIVE_MODE" MOCK_CHECKSUMS_FILE="$MOCK_CHECKSUMS_FILE" \
    MOCK_ARCHIVE_FILE="$MOCK_ARCHIVE_FILE" MOCK_TAG="$MOCK_TAG" \
    sh "$INSTALL" 2>&1)"
  STATUS=$?
  set -e
}

expect_failure() {
  local label="$1"
  [ "$STATUS" -ne 0 ] || fail "$label: expected a non-zero exit, got 0. Output: $OUTPUT"
  pass "$label"
}

assert_not_installed() {
  local label="$1" dest="$2"
  [ ! -e "$dest/$BINARY_NAME" ] || fail "$label: binary was installed at $dest/$BINARY_NAME"
}

assert_no_archive_request() {
  local label="$1"
  if grep -Fq "$ARCHIVE_NAME" "$CURRENT_LOG" 2>/dev/null; then
    fail "$label: install.sh requested the release archive before failing"
  fi
  pass "$label: archive was never downloaded"
}

echo "==> Case 1: GitHub latest-release API failure and empty response fail closed"
reset_mocks
MOCK_LATEST_MODE=error
DEST="$WORK/dest-1a"
run_install "$DEST" "$FULLBIN"
expect_failure "latest-release API HTTP error exits non-zero"
if grep -Eq "Installing GoRoute AI Gateway v0\.[0-9]+\.[0-9]+" <<<"$OUTPUT"; then
  fail "latest-release API error silently downgraded to a hardcoded version"
fi
assert_not_installed "latest-release API error" "$DEST"

reset_mocks
MOCK_LATEST_MODE=empty
DEST="$WORK/dest-1b"
run_install "$DEST" "$FULLBIN"
expect_failure "empty latest-release response exits non-zero"
if grep -Eq "Installing GoRoute AI Gateway v0\.[0-9]+\.[0-9]+" <<<"$OUTPUT"; then
  fail "empty latest-release response silently downgraded to a hardcoded version"
fi
assert_not_installed "empty latest-release response" "$DEST"

echo "==> Case 2: missing checksums.txt fails before archive download"
reset_mocks
MOCK_CHECKSUMS_MODE=error
DEST="$WORK/dest-2"
run_install "$DEST" "$FULLBIN"
expect_failure "checksums.txt HTTP error exits non-zero"
assert_no_archive_request "checksums.txt HTTP error"
assert_not_installed "checksums.txt HTTP error" "$DEST"

echo "==> Case 3: missing SHA-256 tool fails before checksums/archive download"
reset_mocks
DEST="$WORK/dest-3"
run_install "$DEST" "$MINBIN"
expect_failure "no sha256sum/shasum exits non-zero"
if grep -Fq "checksums.txt" "$CURRENT_LOG" 2>/dev/null; then
  fail "missing SHA-256 tool still downloaded checksums.txt"
fi
assert_no_archive_request "missing SHA-256 tool"
assert_not_installed "missing SHA-256 tool" "$DEST"

echo "==> Case 4: substring-only and mismatched checksum entries fail before extraction"
reset_mocks
{
  printf '%s  %s.bak\n' "$REAL_SUM" "$ARCHIVE_NAME"
  printf '%s  unrelated.tar.gz\n' "$REAL_SUM"
} > "$MOCK_CHECKSUMS_FILE"
DEST="$WORK/dest-4a"
run_install "$DEST" "$FULLBIN"
expect_failure "substring-only checksum entry exits non-zero"
assert_not_installed "substring-only checksum entry" "$DEST"

reset_mocks
WRONG_SUM="1111111111111111111111111111111111111111111111111111111111111111"
printf '%s  %s\n' "$WRONG_SUM" "$ARCHIVE_NAME" > "$MOCK_CHECKSUMS_FILE"
DEST="$WORK/dest-4b"
run_install "$DEST" "$FULLBIN"
expect_failure "checksum mismatch exits non-zero"
assert_not_installed "checksum mismatch" "$DEST"

echo "==> Case 5: exact SHA-256 match extracts and installs successfully"
reset_mocks
printf '%s  %s\n' "$REAL_SUM" "$ARCHIVE_NAME" > "$MOCK_CHECKSUMS_FILE"
DEST="$WORK/dest-5"
run_install "$DEST" "$FULLBIN"
[ "$STATUS" -eq 0 ] || fail "exact match: expected success, got exit $STATUS. Output: $OUTPUT"
[ -x "$DEST/$BINARY_NAME" ] || fail "exact match: installed binary missing or not executable"
cmp -s "$STAGE/$BINARY_NAME" "$DEST/$BINARY_NAME" || fail "exact match: installed binary differs from archive contents"
grep -Fq "Successfully installed GoRoute AI Gateway" <<<"$OUTPUT" || fail "exact match: success message missing"
pass "exact SHA-256 match installs cleanly"

echo "PASS: install.sh security contract tests succeeded."
