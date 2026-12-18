#!/usr/bin/env bash
# Fail closed if a candidate release tag falls within any `retract` directive in go.mod.
# Usage: scripts/check-release-tag-not-retracted.sh <tag> [go.mod]
set -euo pipefail

export LC_ALL=C

TAG="${1:-}"
GOMOD_PATH="${2:-go.mod}"

if [ -z "$TAG" ]; then
  echo "FAIL: missing release tag argument" >&2
  exit 1
fi

if [ ! -f "$GOMOD_PATH" ]; then
  echo "FAIL: go.mod not found at ${GOMOD_PATH}" >&2
  exit 1
fi

SEMVER_RE='^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-(0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)(\.(0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*))*)?(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$'
if [[ ! "$TAG" =~ $SEMVER_RE ]]; then
  echo "FAIL: invalid SemVer tag '${TAG}'" >&2
  exit 1
fi

awk -v target="$TAG" -v gomod="$GOMOD_PATH" '
function split_semver(v, allow_build, out,    core, pre, m, n, parts, re) {
  if (allow_build) {
    re = "^v(0|[1-9][0-9]*)\\.(0|[1-9][0-9]*)\\.(0|[1-9][0-9]*)(-(0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)(\\.(0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*))*)?(\\+[0-9A-Za-z-]+(\\.[0-9A-Za-z-]+)*)?$"
  } else {
    re = "^v(0|[1-9][0-9]*)\\.(0|[1-9][0-9]*)\\.(0|[1-9][0-9]*)(-(0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)(\\.(0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*))*)?$"
  }
  if (v !~ re) {
    return 0
  }
  sub(/\+.*$/, "", v)
  v = substr(v, 2)
  pre = ""
  m = index(v, "-")
  if (m > 0) {
    core = substr(v, 1, m - 1)
    pre = substr(v, m + 1)
  } else {
    core = v
  }
  n = split(core, parts, ".")
  if (n != 3) return 0
  out["maj"] = parts[1] + 0
  out["min"] = parts[2] + 0
  out["pat"] = parts[3] + 0
  out["pre"] = pre
  return 1
}

function cmp_pre(a, b,    pa, pb, na, nb, i, lim, ia, ib, numa, numb) {
  if (a == b) return 0
  if (a == "") return 1
  if (b == "") return -1
  na = split(a, pa, ".")
  nb = split(b, pb, ".")
  lim = (na < nb ? na : nb)
  for (i = 1; i <= lim; i++) {
    ia = pa[i]; ib = pb[i]
    if (ia == ib) continue
    numa = (ia ~ /^[0-9]+$/)
    numb = (ib ~ /^[0-9]+$/)
    if (numa && numb) return (ia + 0 < ib + 0 ? -1 : 1)
    if (numa && !numb) return -1
    if (!numa && numb) return 1
    return (ia < ib ? -1 : 1)
  }
  if (na < nb) return -1
  if (na > nb) return 1
  return 0
}

function cmp_parsed(sa, sb) {
  if (sa["maj"] != sb["maj"]) return (sa["maj"] < sb["maj"] ? -1 : 1)
  if (sa["min"] != sb["min"]) return (sa["min"] < sb["min"] ? -1 : 1)
  if (sa["pat"] != sb["pat"]) return (sa["pat"] < sb["pat"] ? -1 : 1)
  return cmp_pre(sa["pre"], sb["pre"])
}

function unquote_version(v) {
  gsub(/^[ \t\r]+|[ \t\r]+$/, "", v)
  if (length(v) >= 2 && substr(v, 1, 1) == "\"" && substr(v, length(v), 1) == "\"") {
    v = substr(v, 2, length(v) - 2)
  }
  return v
}

function check_spec(spec,    lo, hi, comma, slo, shi) {
  gsub(/^[ \t\r]+|[ \t\r]+$/, "", spec)
  if (spec == "") {
    printf "FAIL: empty retract spec in %s\n", gomod > "/dev/stderr"
    parse_err = 1
    return
  }
  if (substr(spec, 1, 1) == "[") {
    if (substr(spec, length(spec), 1) != "]") {
      printf "FAIL: malformed retract interval in %s: %s\n", gomod, spec > "/dev/stderr"
      parse_err = 1
      return
    }
    spec = substr(spec, 2, length(spec) - 2)
    comma = index(spec, ",")
    if (comma == 0 || index(substr(spec, comma + 1), ",") > 0) {
      printf "FAIL: malformed retract interval in %s: [%s]\n", gomod, spec > "/dev/stderr"
      parse_err = 1
      return
    }
    lo = unquote_version(substr(spec, 1, comma - 1))
    hi = unquote_version(substr(spec, comma + 1))
  } else {
    lo = unquote_version(spec)
    hi = lo
  }
  if (!split_semver(lo, 0, slo)) {
    printf "FAIL: malformed retract lower bound %s in %s\n", lo, gomod > "/dev/stderr"
    parse_err = 1
    return
  }
  if (!split_semver(hi, 0, shi)) {
    printf "FAIL: malformed retract upper bound %s in %s\n", hi, gomod > "/dev/stderr"
    parse_err = 1
    return
  }
  if (cmp_parsed(slo, shi) > 0) {
    printf "FAIL: inverted retract interval [%s, %s] in %s\n", lo, hi, gomod > "/dev/stderr"
    parse_err = 1
    return
  }
  if (cmp_parsed(starget, slo) >= 0 && cmp_parsed(starget, shi) <= 0) {
    printf "FAIL: release tag %s is retracted by %s ([%s, %s]); refusing to publish.\n", target, gomod, lo, hi > "/dev/stderr"
    retracted = 1
  }
}

BEGIN {
  if (!split_semver(target, 1, starget)) {
    printf "FAIL: invalid SemVer tag %s\n", target > "/dev/stderr"
    parse_err = 1
    exit 2
  }
}

{
  line = $0
  sub(/\/\/.*$/, "", line)
  gsub(/^[ \t\r]+|[ \t\r]+$/, "", line)
  if (line == "") next

  if (in_block) {
    if (line == ")") {
      in_block = 0
      next
    }
    if (index(line, ")") > 0) {
      printf "FAIL: unexpected closing parenthesis in retract block in %s: %s\n", gomod, line > "/dev/stderr"
      parse_err = 1
      next
    }
    check_spec(line)
    next
  }

  if (line ~ /^retract[ \t\r]*\($/) {
    in_block = 1
    next
  }
  if (line ~ /^retract[ \t\r]*\(.*\)$/) {
    sub(/^retract[ \t\r]*\(/, "", line)
    sub(/\)$/, "", line)
    gsub(/^[ \t\r]+|[ \t\r]+$/, "", line)
    if (line != "") {
      check_spec(line)
    }
    next
  }
  if (line ~ /^retract[ \t\r]*\[/) {
    sub(/^retract[ \t\r]*/, "", line)
    check_spec(line)
    next
  }
  if (line ~ /^retract[ \t\r]+/) {
    sub(/^retract[ \t\r]+/, "", line)
    check_spec(line)
    next
  }
  if (line ~ /^retract([^A-Za-z0-9_]|$)/) {
    printf "FAIL: unrecognized retract syntax in %s: %s\n", gomod, line > "/dev/stderr"
    parse_err = 1
    next
  }
}

END {
  if (in_block) {
    printf "FAIL: unclosed retract block in %s\n", gomod > "/dev/stderr"
    exit 2
  }
  if (parse_err) exit 2
  if (retracted) exit 1
  printf "ok: release tag %s is not retracted in %s\n", target, gomod
}
' "$GOMOD_PATH"
