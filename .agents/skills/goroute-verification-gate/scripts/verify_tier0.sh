#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(git rev-parse --show-toplevel)"
cd "$ROOT_DIR"

echo "==> [1/6] Checking Go formatting (read-only)..."
UNFORMATTED="$(gofmt -l .)"
if [ -n "$UNFORMATTED" ]; then
  echo "❌ Unformatted Go files detected:"
  echo "$UNFORMATTED"
  exit 1
fi

echo "==> [2/6] Running go vet..."
go vet ./...

echo "==> [3/6] Validating OpenAPI & 5-release MCP contracts (make specgen)..."
make specgen
if ! git diff --exit-code -- internal/openapi internal/mcp/spec; then
  echo "❌ Generated OpenAPI/MCP artifacts are stale; run 'make specgen' and commit the regenerated files."
  exit 1
fi

echo "==> [4/6] Checking embedded Operator Web UI dist parity & bundle budget..."
make ui-check-dist

echo "==> [5/6] Compiling gateway and goroute CLI binaries..."
CGO_ENABLED=0 go build -trimpath -o /dev/null ./cmd/gateway
CGO_ENABLED=0 go build -trimpath -o /dev/null ./cmd/goroute

echo "==> [6/6] Running unit & guardrail test suites with -race..."
go test -race -count=1 ./internal/... ./pkg/... ./cmd/... ./tests/guardrails/...

if command -v gitleaks >/dev/null 2>&1; then
  echo "==> [Bonus] Running gitleaks secret scan on staged changes..."
  gitleaks protect --staged --config=.gitleaks.toml
fi

echo "✨ All GoRoute Tier 0 + Tier 1 unit/guardrail checks passed!"
