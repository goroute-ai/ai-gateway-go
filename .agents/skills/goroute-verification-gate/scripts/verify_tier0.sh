#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(git rev-parse --show-toplevel)"
cd "$ROOT_DIR"

echo "==> [1/9] Checking Go formatting (read-only)..."
UNFORMATTED="$(gofmt -l .)"
if [ -n "$UNFORMATTED" ]; then
  echo "❌ Unformatted Go files detected:"
  echo "$UNFORMATTED"
  exit 1
fi

echo "==> [2/9] Running go vet and go mod tidy -diff..."
go vet ./...
if [ -n "$(go mod tidy -diff)" ]; then
  echo "❌ go.mod/go.sum out of sync; run 'go mod tidy'."
  exit 1
fi

echo "==> [3/9] Validating OpenAPI & 5-release MCP contracts (make specgen)..."
make specgen
if ! git diff --exit-code -- internal/openapi internal/mcp/spec; then
  echo "❌ Generated OpenAPI/MCP artifacts are stale; run 'make specgen' and commit the regenerated files."
  exit 1
fi

echo "==> [4/9] Validating embedded model catalog (235 callable models)..."
go run ./cmd/catalog-sync -check

echo "==> [5/9] Checking embedded Operator Web UI dist parity, bundle budget & tests..."
make ui-check-dist
if [ -d web/node_modules ] && command -v npm >/dev/null 2>&1; then
  (cd web && npm run typecheck && npm test)
fi

echo "==> [6/9] Compiling gateway and goroute CLI binaries..."
CGO_ENABLED=0 go build -trimpath -o /dev/null ./cmd/gateway
CGO_ENABLED=0 go build -trimpath -o /dev/null ./cmd/goroute

echo "==> [7/9] Running unit & guardrail test suites with -race..."
go test -race -count=1 ./internal/... ./pkg/... ./cmd/... ./tests/guardrails/...

echo "==> [8/9] Running release workflow, Compose & Helm security gate tests..."
make release-gate-test

echo "==> [9/9] Running optional local incremental lint & secret hygiene scans..."
LINT_BASE_REV="HEAD~1"
if git rev-parse --verify origin/main >/dev/null 2>&1; then
  LINT_BASE_REV="origin/main"
fi
if command -v golangci-lint >/dev/null 2>&1; then
  golangci-lint run --new-from-rev="$LINT_BASE_REV" ./...
elif [ -x "$(go env GOPATH)/bin/golangci-lint" ]; then
  "$(go env GOPATH)/bin/golangci-lint" run --new-from-rev="$LINT_BASE_REV" ./...
else
  echo "ℹ️  golangci-lint not installed; skipping local incremental lint."
fi

if command -v gitleaks >/dev/null 2>&1; then
  gitleaks protect --config=.gitleaks.toml --redact
  gitleaks protect --staged --config=.gitleaks.toml --redact
else
  echo "ℹ️  gitleaks not installed; skipping working-tree secret scan."
fi

echo "✨ All GoRoute Tier 0 + Tier 1 unit/guardrail/release-gate checks passed!"
