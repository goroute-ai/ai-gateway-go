#!/usr/bin/env bash
# Materialize non-expired Trivy ignore entries from .github/security-exceptions.yml.
set -euo pipefail

EXCEPTIONS_PATH="${1:-.github/security-exceptions.yml}"
OUTPUT_PATH="${2:-.trivyignore}"

if [ ! -f "$EXCEPTIONS_PATH" ]; then
  : > "$OUTPUT_PATH"
  exit 0
fi

TODAY="$(date -u +%Y-%m-%d)"

awk -v today="$TODAY" -v out="$OUTPUT_PATH" '
function flush_entry(    m, d) {
  if (!has_entry) return
  if (vuln_id == "") {
    printf "security exception has empty id\n" > "/dev/stderr"
    failed = 1
    return
  }
  if (expires == "") {
    printf "security exception %s is missing expires\n", vuln_id > "/dev/stderr"
    failed = 1
    return
  }
  if (expires !~ /^[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]$/) {
    printf "security exception %s has invalid expires date %s (expected YYYY-MM-DD)\n", vuln_id, expires > "/dev/stderr"
    failed = 1
    return
  }
  m = substr(expires, 6, 2) + 0
  d = substr(expires, 9, 2) + 0
  if (m < 1 || m > 12 || d < 1 || d > 31) {
    printf "security exception %s has invalid calendar date %s\n", vuln_id, expires > "/dev/stderr"
    failed = 1
    return
  }
  if (expires < today) {
    printf "security exception %s expired on %s\n", vuln_id, expires > "/dev/stderr"
    expired = 1
    return
  }
  ignore[++n_ignore] = vuln_id
}

{
  line = $0
  sub(/[[:space:]]*#.*/, "", line)
  if (line ~ /^[[:space:]]*-[[:space:]]+id:[[:space:]]*[^[:space:]]+/) {
    flush_entry()
    sub(/^[[:space:]]*-[[:space:]]+id:[[:space:]]*/, "", line)
    sub(/[[:space:]]+$/, "", line)
    gsub(/^["\047]|["\047]$/, "", line)
    vuln_id = line
    expires = ""
    has_entry = 1
    next
  }
  if (has_entry && line ~ /^[[:space:]]+expires:[[:space:]]*[^[:space:]]+/) {
    sub(/^[[:space:]]+expires:[[:space:]]*/, "", line)
    sub(/[[:space:]]+$/, "", line)
    gsub(/^["\047]|["\047]$/, "", line)
    expires = line
  }
}

END {
  flush_entry()
  if (failed || expired) {
    exit 1
  }
  printf "" > out
  for (i = 1; i <= n_ignore; i++) {
    printf "%s\n", ignore[i] >> out
  }
  close(out)
}
' "$EXCEPTIONS_PATH"
