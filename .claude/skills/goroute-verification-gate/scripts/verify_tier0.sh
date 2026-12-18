#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(git rev-parse --show-toplevel)"
cd "$ROOT_DIR"

echo "==> [1/10] Checking Go formatting (read-only)..."
UNFORMATTED="$(gofmt -l .)"
if [ -n "$UNFORMATTED" ]; then
  echo "❌ Unformatted Go files detected:"
  echo "$UNFORMATTED"
  exit 1
fi

echo "==> [2/10] Running go vet and go mod tidy -diff (GOWORK=off)..."
GOWORK=off go vet ./...
(cd pkg/gateway/client && GOWORK=off go vet ./...)
if [ -n "$(GOWORK=off go mod tidy -diff)" ]; then
  echo "❌ go.mod/go.sum out of sync; run 'GOWORK=off go mod tidy'."
  exit 1
fi
if [ -n "$(cd pkg/gateway/client && GOWORK=off go mod tidy -diff)" ]; then
  echo "❌ pkg/gateway/client/go.mod/go.sum out of sync; run '(cd pkg/gateway/client && GOWORK=off go mod tidy)'."
  exit 1
fi

echo "==> [3/10] Validating OpenAPI, 5-release MCP, Knowledge Graph & Claude mirrors (make specgen)..."
make specgen
SPECGEN_PATHS=(internal/openapi internal/mcp/spec)
if [ -f docs/graph.json ]; then
  SPECGEN_PATHS+=(docs/graph.json)
fi
if [ -f docs/graph.md ]; then
  SPECGEN_PATHS+=(docs/graph.md)
fi
if [ -d .claude ]; then
  SPECGEN_PATHS+=(.claude)
fi
if ! git diff --exit-code -- "${SPECGEN_PATHS[@]}"; then
  echo "❌ Generated OpenAPI/MCP/Graph/Claude artifacts are stale; run 'make specgen' and commit the regenerated files."
  exit 1
fi
if [ -d .claude ] && [ -n "$(git status --porcelain -- .claude/)" ]; then
  echo "❌ Untracked or modified files under .claude/; run 'make specgen' and commit or clean them."
  exit 1
fi

echo "==> [4/10] Running agent tooling tests (make test-agent-tools)..."
make test-agent-tools

echo "==> [5/10] Validating embedded model catalog (235 callable models)..."
go run ./cmd/catalog-sync -check

echo "==> [6/10] Checking embedded Operator Web UI dist parity, bundle budget & tests..."
make ui-check-dist
if [ -d web/node_modules ] && command -v npm >/dev/null 2>&1; then
  (cd web && npm run typecheck && npm run lint -- --quiet && npm test)
fi

echo "==> [7/10] Compiling gateway and goroute CLI binaries (CGO_ENABLED=0)..."
CGO_ENABLED=0 GOWORK=off go build -trimpath -o /dev/null ./cmd/gateway
CGO_ENABLED=0 GOWORK=off go build -trimpath -o /dev/null ./cmd/goroute

echo "==> [8/10] Running unit & guardrail test suites with -race..."
GOWORK=off go test -race -count=1 ./internal/... ./pkg/... ./cmd/... ./tests/guardrails/...
(cd pkg/gateway/client && GOWORK=off go test -race -count=1 ./...)

echo "==> [9/10] Running release workflow, Compose & Helm security gate tests..."
make release-gate-test

echo "==> [10/10] Running Tier-A lint & secret hygiene scans (when installed)..."
if command -v golangci-lint >/dev/null 2>&1 || [ -x "$(go env GOPATH)/bin/golangci-lint" ]; then
  make lint-tier-a
else
  echo "ℹ️  golangci-lint not installed; skipping Tier-A lint."
fi

if command -v gitleaks >/dev/null 2>&1; then
  make security-scan
else
  echo "ℹ️  gitleaks not installed; skipping working-tree secret scan."
fi

echo "✨ All GoRoute Tier 0 + Tier 1 unit/guardrail/release-gate checks passed!"
