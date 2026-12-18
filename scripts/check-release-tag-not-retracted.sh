#!/usr/bin/env bash
# Fail closed if a candidate release tag falls within any `retract` directive in go.mod
# or (with --forbid-local-replace) if the target module contains a local filesystem replace.
# Usage: scripts/check-release-tag-not-retracted.sh [--forbid-local-replace] <tag> [go.mod]
set -euo pipefail

export LC_ALL=C

FORBID_LOCAL_REPLACE=0
POSITIONAL=()
while [ "$#" -gt 0 ]; do
  case "$1" in
    --forbid-local-replace)
      FORBID_LOCAL_REPLACE=1
      ;;
    --)
      shift
      while [ "$#" -gt 0 ]; do
        POSITIONAL+=("$1")
        shift
      done
      break
      ;;
    -*)
      echo "FAIL: unknown option '${1}'" >&2
      exit 1
      ;;
    *)
      POSITIONAL+=("$1")
      ;;
  esac
  shift
done

if [ "${#POSITIONAL[@]}" -lt 1 ] || [ "${#POSITIONAL[@]}" -gt 2 ]; then
  echo "FAIL: expected <tag> [go.mod]" >&2
  exit 1
fi

TAG="${POSITIONAL[0]}"
GOMOD_ARG="${POSITIONAL[1]:-}"

if [ -z "$TAG" ]; then
  echo "FAIL: missing release tag argument" >&2
  exit 1
fi

SEMVER_PART="$TAG"
GOMOD_PATH="${GOMOD_ARG:-go.mod}"
if [[ "$TAG" == */* ]]; then
  SUBDIR="${TAG%/*}"
  SEMVER_PART="${TAG##*/}"
  if [ -z "$SUBDIR" ] || [[ "$SUBDIR" == /* ]] || [[ "$SUBDIR" == */ ]] || [[ "$SUBDIR" == *//* ]] || [[ ! "$SUBDIR" =~ ^[A-Za-z0-9._/-]+$ ]]; then
    echo "FAIL: invalid submodule tag prefix '${SUBDIR}'" >&2
    exit 1
  fi
  IFS='/' read -r -a SUBDIR_PARTS <<< "$SUBDIR"
  for part in "${SUBDIR_PARTS[@]}"; do
    if [ -z "$part" ] || [ "$part" = "." ] || [ "$part" = ".." ]; then
      echo "FAIL: invalid submodule tag path segment '${part}' in '${TAG}'" >&2
      exit 1
    fi
  done
  if [ -z "$GOMOD_ARG" ]; then
    GOMOD_PATH="${SUBDIR}/go.mod"
  fi
fi

if [ ! -f "$GOMOD_PATH" ]; then
  echo "FAIL: go.mod not found at ${GOMOD_PATH}" >&2
  exit 1
fi

SEMVER_RE='^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-(0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)(\.(0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*))*)?(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$'
if [[ ! "$SEMVER_PART" =~ $SEMVER_RE ]]; then
  echo "FAIL: invalid SemVer tag '${TAG}'" >&2
  exit 1
fi

awk -v target="$SEMVER_PART" -v display_tag="$TAG" -v gomod="$GOMOD_PATH" -v forbid_local_replace="$FORBID_LOCAL_REPLACE" '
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
    printf "FAIL: release tag %s is retracted by %s ([%s, %s]); refusing to publish.\n", display_tag, gomod, lo, hi > "/dev/stderr"
    retracted = 1
  }
}

function check_replace_spec(spec,    arrow, rhs) {
  arrow = index(spec, "=>")
  if (arrow == 0) return
  rhs = substr(spec, arrow + 2)
  rhs = unquote_version(rhs)
  if (rhs == "." || rhs == ".." || rhs ~ /^\.\// || rhs ~ /^\.\.\// || rhs ~ /^\//) {
    if (forbid_local_replace == 1) {
      printf "FAIL: local filesystem replace directive forbidden for release tag %s in %s: %s\n", display_tag, gomod, spec > "/dev/stderr"
      local_replace = 1
    }
  }
}

BEGIN {
  if (!split_semver(target, 1, starget)) {
    printf "FAIL: invalid SemVer tag %s\n", display_tag > "/dev/stderr"
    parse_err = 1
    exit 2
  }
}

{
  line = $0
  sub(/\/\/.*$/, "", line)
  gsub(/^[ \t\r]+|[ \t\r]+$/, "", line)
  if (line == "") next

  if (in_replace_block) {
    if (line == ")") {
      in_replace_block = 0
      next
    }
    if (index(line, ")") > 0) {
      printf "FAIL: unexpected closing parenthesis in replace block in %s: %s\n", gomod, line > "/dev/stderr"
      parse_err = 1
      next
    }
    check_replace_spec(line)
    next
  }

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

  if (line ~ /^replace[ \t\r]*\($/) {
    in_replace_block = 1
    next
  }
  if (line ~ /^replace[ \t\r]*\(.*\)$/) {
    sub(/^replace[ \t\r]*\(/, "", line)
    sub(/\)$/, "", line)
    gsub(/^[ \t\r]+|[ \t\r]+$/, "", line)
    if (line != "") {
      check_replace_spec(line)
    }
    next
  }
  if (line ~ /^replace[ \t\r]+/) {
    sub(/^replace[ \t\r]+/, "", line)
    check_replace_spec(line)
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
  if (in_replace_block) {
    printf "FAIL: unclosed replace block in %s\n", gomod > "/dev/stderr"
    exit 2
  }
  if (parse_err) exit 2
  if (retracted || local_replace) exit 1
  printf "ok: release tag %s is not retracted in %s\n", display_tag, gomod
}
' "$GOMOD_PATH"
