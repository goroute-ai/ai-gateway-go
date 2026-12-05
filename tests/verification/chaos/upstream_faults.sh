#!/usr/bin/env bash
set -euo pipefail

: "${CA_CERT:?}"
: "${REPORT_DIR:?}"

ts() { date -u +%Y-%m-%dT%H:%M:%SZ; }
clog() { printf '[%s] [chaos-upstream] %s\n' "$(ts)" "$*"; }

fixtures="https://fixtures.prod.test:18443"

check() {
  local name="$1" path="$2" want="$3"
  local code
  code="$(curl -sS -o /dev/null -w '%{http_code}' --cacert "$CA_CERT" \
    --resolve "fixtures.prod.test:18443:127.0.0.1" \
    -H 'Content-Type: application/json' \
    -d '{"model":"gpt-4o-mini","messages":[{"role":"user","content":"fault probe"}]}' \
    "$fixtures$path" || true)"
  clog "$name status=$code want=$want"
  [[ "$code" == "$want" ]]
}

clog "==> verifying deterministic upstream fault fixtures"
check 429 "/llm/fault/429/v1/chat/completions" 429
check 500 "/llm/fault/500/v1/chat/completions" 500
check truncate "/llm/fault/truncate/v1/chat/completions" 200
check bad-sse "/llm/fault/bad-sse/v1/chat/completions" 200
clog "PASS: upstream fault fixtures are deterministic"
