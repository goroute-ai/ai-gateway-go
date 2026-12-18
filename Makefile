.PHONY: all build build-headless fmt vet lint lint-tier-a deadcode bench-mem test test-unit test-guardrails test-agent-tools test-e2e test-live-up test-live-down test-keycloak-up test-keycloak-down test-postgres test-e2e-strict test-ui-e2e test-prod-docker test-cache-prod-docker test-obs-prod-docker test-verify test-verify-live test-verify-functional test-verify-matrix test-verify-load test-verify-chaos test-verify-dr test-verify-slo test-verify-k8s test-verify-ollama test-verify-full test-security security-scan security-pr security-pr-full security-secrets install-hooks specgen nav catalog-sync run docker-build docker-up docker-down clean release-assets release-check release-gate-test ui-install ui-build ui-check-dist ui-dev

VERSION       ?= v0.6.0
COMMIT        ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo dev)
DATE          ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
GO_TEST_FLAGS ?= -race -v -count=1

all: release-check

# ------------------------------------------------------------------------------
# Code Generation & Build
# ------------------------------------------------------------------------------

generate:
	go generate ./...

build: generate
	@mkdir -p bin
	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X main.version=$(VERSION) -X main.commit=$(COMMIT) -X main.date=$(DATE)" -o bin/ai-gateway ./cmd/gateway

build-headless:
	@mkdir -p bin
	CGO_ENABLED=0 go build -trimpath -tags noui -ldflags="-s -w -X main.version=$(VERSION) -X main.commit=$(COMMIT) -X main.date=$(DATE)" -o bin/ai-gateway-headless ./cmd/gateway

build-cli:
	@mkdir -p bin
	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X main.version=$(VERSION) -X main.commit=$(COMMIT) -X main.date=$(DATE)" -o bin/goroute ./cmd/goroute

run:
	go run ./cmd/gateway -config configs/config.yaml

# ------------------------------------------------------------------------------
# Code Formatting & Static Analysis
# ------------------------------------------------------------------------------

fmt:
	@echo "==> Running gofmt..."
	@gofmt -s -w .

vet:
	@echo "==> Running go vet..."
	@GOWORK=off go vet ./...
	@(cd pkg/gateway/client && GOWORK=off go vet ./...)

lint: vet
	@if command -v golangci-lint >/dev/null 2>&1; then \
		echo "==> Running golangci-lint..."; \
		GOWORK=off golangci-lint run ./...; \
		(cd pkg/gateway/client && GOWORK=off golangci-lint run -c ../../../.golangci.yml ./...); \
	elif [ -x "$$(go env GOPATH)/bin/golangci-lint" ]; then \
		echo "==> Running golangci-lint from GOPATH/bin..."; \
		GOWORK=off "$$(go env GOPATH)/bin/golangci-lint" run ./...; \
		(cd pkg/gateway/client && GOWORK=off "$$(go env GOPATH)/bin/golangci-lint" run -c ../../../.golangci.yml ./...); \
	else \
		echo "golangci-lint is required for make lint; install the pinned version with: go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.15.0"; \
		exit 1; \
	fi

lint-tier-a: vet
	@if command -v golangci-lint >/dev/null 2>&1; then \
		echo "==> Running full-repo Tier-A golangci-lint..."; \
		GOWORK=off golangci-lint run -c .golangci.tier-a.yml ./...; \
		(cd pkg/gateway/client && GOWORK=off golangci-lint run -c ../../../.golangci.tier-a.yml ./...); \
	elif [ -x "$$(go env GOPATH)/bin/golangci-lint" ]; then \
		echo "==> Running full-repo Tier-A golangci-lint from GOPATH/bin..."; \
		GOWORK=off "$$(go env GOPATH)/bin/golangci-lint" run -c .golangci.tier-a.yml ./...; \
		(cd pkg/gateway/client && GOWORK=off "$$(go env GOPATH)/bin/golangci-lint" run -c ../../../.golangci.tier-a.yml ./...); \
	else \
		echo "golangci-lint is required for make lint-tier-a; install the pinned version with: go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.15.0"; \
		exit 1; \
	fi

deadcode:
	@echo "==> Running deadcode reachability analysis..."
	@if command -v deadcode >/dev/null 2>&1; then \
		deadcode ./cmd/... ./internal/... ./pkg/...; \
	elif [ -x "$$(go env GOPATH)/bin/deadcode" ]; then \
		"$$(go env GOPATH)/bin/deadcode" ./cmd/... ./internal/... ./pkg/...; \
	else \
		echo "deadcode not installed; run: go install golang.org/x/tools/cmd/deadcode@latest"; \
	fi

specgen:
	@echo "==> Regenerating gateway OpenAPI + MCP spec types, validating contracts, and updating docs knowledge graph..."
	@go generate ./internal/mcp/spec
	@go generate ./internal/openapi

nav:
	@go run ./cmd/specgen nav $(ARGS)

catalog-sync:
	@echo "==> Regenerating embedded model catalog from upstream source..."
	go run ./cmd/catalog-sync -source "$${UPSTREAM_MODEL_CATALOG:-model_prices_and_context_window.json}" -out internal/modelcatalog/catalog.json.gz

# ------------------------------------------------------------------------------
# Testing Suites
# ------------------------------------------------------------------------------

test-agent-tools:
	@echo "==> Running agent tooling tests..."
	go test -race -count=1 ./cmd/specgen/...

bench-mem:
	@echo "==> Running allocation benchmarks (-benchmem -count=5)..."
	go test -run='^$$' -bench=. -benchmem -count=5 \
		./internal/adapter/sse/... \
		./internal/cache/... \
		./internal/adapter/groq/... \
		./internal/adapter/openrouter/... \
		./internal/router/... \
		./internal/auth/... \
		./internal/server/... \
		./internal/redaction/...

test:
	@echo "==> Running full test suite with race detector..."
	GOWORK=off go test -race -v -count=1 ./...
	(cd pkg/gateway/client && GOWORK=off go test -race -v -count=1 ./...)

test-unit:
	@echo "==> Running unit tests with race detector..."
	GOWORK=off go test -race -v -count=1 ./internal/... ./pkg/...
	(cd pkg/gateway/client && GOWORK=off go test -race -v -count=1 ./...)

test-guardrails:
	@echo "==> Running isolated guardrails tests with race detector..."
	go test -race -v -count=1 ./internal/guardrails/... ./tests/guardrails/...

test-e2e:
	@echo "==> Running live stack end-to-end integration tests..."
	go test -race -v -count=1 ./tests/e2e

test-live-up:
	@echo "==> Starting isolated PostgreSQL 16 + Redis 8 test stack..."
	docker compose -f deployments/docker-compose.test.yml up -d --wait

test-live-down:
	@echo "==> Stopping isolated test stack..."
	docker compose -f deployments/docker-compose.test.yml --profile fullstack --profile keycloak down -v

test-keycloak-up:
	@echo "==> Starting local Keycloak 26 OIDC test IdP (port 18081)..."
	docker compose -f deployments/docker-compose.test.yml --profile keycloak up -d --wait keycloak-test

test-keycloak-down:
	@echo "==> Stopping local Keycloak 26 OIDC test IdP..."
	docker compose -f deployments/docker-compose.test.yml --profile keycloak stop keycloak-test && docker compose -f deployments/docker-compose.test.yml --profile keycloak rm -f keycloak-test

test-postgres:
	@echo "==> Running live PostgreSQL migration & persistence tests..."
	bash scripts/with-live-deps.sh go test $(GO_TEST_FLAGS) ./internal/storage/...

test-e2e-strict:
	@echo "==> Running strict live-stack E2E tests (no skips allowed)..."
	bash scripts/with-live-deps.sh go test $(GO_TEST_FLAGS) ./tests/e2e/...

test-ui-e2e:
	@echo "==> Running headless Chromium Operator Web UI E2E suite (SSO, Virtual Keys & Multi-Window Quotas)..."
	bash scripts/with-live-deps.sh --preserve-dsn bash tests/ui-e2e/run_ui_e2e.sh

test-prod-docker:
	@echo "==> Running production-like 2-replica Docker OIDC verification (Suites 1-6)..."
	bash tests/prod-docker/run_prod_tests.sh

test-cache-prod-docker:
	@echo "==> Running production-grade 2-replica Docker Caching verification (local, redis KV, redis-semantic HNSW & FLAT + chaos)..."
	bash tests/cache-prod-docker/run_cache_prod_tests.sh

test-obs-prod-docker:
	@echo "==> Running production-grade 2-replica Docker OTLP Observability verification (Suites O0-O9: traces, metrics, logs, 6-adapter traceparent, SIEM, Redis & collector chaos, redaction sweep, OTEL_* env matrix)..."
	bash tests/obs-prod-docker/run_obs_prod_tests.sh

test-verify:
	@echo "==> Running baseline verification gates (Tier 0, catalog, image scan, Helm lint)..."
	bash tests/verification/run_verification.sh baseline

test-verify-live:
	@echo "==> Running live provider credential preflight and functional verification suites..."
	bash tests/verification/run_verification.sh preflight
	bash tests/verification/run_verification.sh functional

test-verify-functional:
	@echo "==> Running functional verification suites against the production Docker stack..."
	bash tests/verification/run_verification.sh functional

test-verify-matrix:
	@echo "==> Running extended live multi-provider modality and native endpoint verification..."
	bash tests/verification/run_verification.sh matrix

test-verify-load:
	@echo "==> Running k6 smoke, load, streaming, spike, and payload scenarios..."
	bash tests/verification/run_verification.sh load

test-verify-chaos:
	@echo "==> Running Redis, PostgreSQL, replica kill, upstream fault, mid-stream crash, and outbox chaos..."
	bash tests/verification/run_verification.sh chaos

test-verify-dr:
	@echo "==> Running disaster recovery and failover suite (Redis Cluster/Sentinel, PostgreSQL HA/backup, rolling upgrade)..."
	bash tests/verification/run_verification.sh dr

test-verify-slo:
	@echo "==> Running Prometheus alert rule validation and live SLO burn-rate drill..."
	bash tests/verification/run_verification.sh slo

test-verify-k8s:
	@echo "==> Running Helm kubeconform validation and kind rolling-upgrade rollout..."
	bash tests/verification/run_verification.sh k8s

test-verify-ollama:
	@echo "==> Running Dockerized live Ollama and OTLP observability verification..."
	bash tests/verification/run_verification.sh ollama

test-verify-full:
	@echo "==> Running full verification suite (baseline, preflight, functional, load, chaos)..."
	bash tests/verification/run_verification.sh all

test-security:
	@echo "==> Running security & vulnerability checks..."
	@if command -v govulncheck >/dev/null 2>&1; then govulncheck ./...; else echo "govulncheck not installed; skipping"; fi
	go test -race -v -count=1 ./internal/security/... ./internal/auth/... ./tests/e2e -run TestSecurity

# ------------------------------------------------------------------------------
# Docker & Deployment
# ------------------------------------------------------------------------------

docker-build:
	docker build --build-arg VERSION=$(VERSION) --build-arg COMMIT=$(COMMIT) --build-arg BUILD_DATE=$(DATE) -t goroute/ai-gateway:$(VERSION) -f deployments/Dockerfile .

docker-up:
	docker compose -f deployments/docker-compose.yml up -d --build

docker-down:
	docker compose -f deployments/docker-compose.yml down

# ------------------------------------------------------------------------------
# Operator Web UI & Chat Playground
# ------------------------------------------------------------------------------

ui-install:
	@echo "==> Installing frontend dependencies in web/..."
	cd web && npm ci

ui-build:
	@echo "==> Building frontend web assets and enforcing bundle budget..."
	cd web && npm run build && node scripts/check-budget.mjs
	@echo "==> Synchronizing compiled distribution to internal/ui/dist/..."
	rm -rf internal/ui/dist/* && cp -R web/dist/* internal/ui/dist/
	@echo "==> Frontend assets built and synchronized successfully."

ui-check-dist:
	@echo "==> Verifying internal/ui/dist synchronization and bundle budget..."
	@if [ -d web/dist ]; then \
		diff -rq web/dist internal/ui/dist >/dev/null || (echo "❌ internal/ui/dist is out of sync with web/dist. Run 'make ui-build' to synchronize." && exit 1); \
		if command -v node >/dev/null 2>&1; then \
			node web/scripts/check-budget.mjs web/dist; \
		fi; \
		echo "==> internal/ui/dist is in sync with web/dist."; \
	else \
		test -f internal/ui/dist/index.html || (echo "❌ internal/ui/dist/index.html missing. Run 'make ui-build'." && exit 1); \
		test -d internal/ui/dist/assets || (echo "❌ internal/ui/dist/assets missing. Run 'make ui-build'." && exit 1); \
		if command -v node >/dev/null 2>&1; then \
			node web/scripts/check-budget.mjs internal/ui/dist; \
		fi; \
		echo "ℹ️  web/dist not present (fresh checkout); verified committed internal/ui/dist assets & bundle budget. Run 'make ui-build' to rebuild from web/src."; \
	fi

security-scan:
	@echo "==> Running full working-tree secret scan (gitleaks --no-git)..."
	gitleaks detect --source=. --config=.gitleaks.toml --no-git --redact

security-pr:
	@echo "==> Running unified pre-PR security scan (Gitleaks, Semgrep, Govulncheck, Gosec, npm audit)..."
	bash scripts/security-scan.sh

security-pr-full:
	@echo "==> Running full pre-PR security scan (+ git history & Trivy container image)..."
	bash scripts/security-scan.sh --history --image

security-secrets:
	@echo "==> Running staged secret scan (gitleaks protect --staged)..."
	gitleaks protect --staged --config=.gitleaks.toml --redact

install-hooks:
	@echo "==> Configuring opt-in git hooks path (.githooks)..."
	git config core.hooksPath .githooks
	@echo "Installed .githooks (pre-commit runs 'make security-secrets'). To remove: git config --unset core.hooksPath"

ui-dev:
	@echo "==> Starting Vite local dev server with API proxy..."
	cd web && npm run dev

# ------------------------------------------------------------------------------
# Release Verification Gate
# ------------------------------------------------------------------------------

clean:
	@echo "==> Cleaning build and test artifacts..."
	@rm -rf gateway bin/ dist/ *.test tests/ui-e2e/node_modules

release-assets:
	@echo "==> Packaging multi-platform binaries, checksums, and Kubernetes/Helm artifacts ($(VERSION))..."
	@rm -rf dist && mkdir -p dist
	@CLEAN_VER="$(patsubst v%,%,$(VERSION))"; \
	for target in "darwin amd64" "darwin arm64" "linux amd64" "linux arm64" "windows amd64"; do \
	  set -- $$target; os="$$1"; arch="$$2"; \
	  for spec in "ai-gateway ./cmd/gateway" "goroute ./cmd/goroute"; do \
	    set -- $$spec; base="$$1"; pkg="$$2"; \
	    stage="dist/stage-$${base}-$${os}-$${arch}"; mkdir -p "$$stage"; \
	    bin_name="$${base}"; [ "$$os" = "windows" ] && bin_name="$${base}.exe"; \
	    CGO_ENABLED=0 GOOS="$$os" GOARCH="$$arch" go build -trimpath \
	      -ldflags="-s -w -X main.version=$(VERSION) -X main.commit=$(COMMIT) -X main.date=$(DATE)" \
	      -o "$${stage}/$${bin_name}" "$$pkg"; \
	    if [ "$$os" = "windows" ]; then \
	      (cd "$$stage" && zip -q "../$${base}_$${CLEAN_VER}_$${os}_$${arch}.zip" "$${bin_name}"); \
	    else \
	      tar -C "$$stage" -czf "dist/$${base}_$${CLEAN_VER}_$${os}_$${arch}.tar.gz" "$${bin_name}"; \
	    fi; \
	    rm -rf "$$stage"; \
	  done; \
	done; \
	tar -czf "dist/goroute-k8s-manifests-$${CLEAN_VER}.tar.gz" -C deployments k8s; \
	if command -v helm >/dev/null 2>&1; then \
	  mkdir -p dist/helm-stage && cp -R deployments/helm/goroute dist/helm-stage/goroute && \
	  (helm package --dependency-update dist/helm-stage/goroute --app-version "$${CLEAN_VER}" -d dist/ || ( \
	    rm -rf dist/helm-stage/goroute/charts dist/helm-stage/goroute/Chart.lock && \
	    sed '/^dependencies:/,$$d' dist/helm-stage/goroute/Chart.yaml > dist/helm-stage/goroute/Chart.yaml.tmp && \
	    mv dist/helm-stage/goroute/Chart.yaml.tmp dist/helm-stage/goroute/Chart.yaml && \
	    helm package dist/helm-stage/goroute --app-version "$${CLEAN_VER}" -d dist/)) && \
	  rm -rf dist/helm-stage; \
	fi; \
	(cd dist && if command -v sha256sum >/dev/null 2>&1; then sha256sum * > .checksums.txt.tmp; else shasum -a 256 * > .checksums.txt.tmp; fi && mv .checksums.txt.tmp checksums.txt); \
	ls -lh dist/

release-check: vet specgen ui-check-dist test-unit test-guardrails test-e2e-strict
	@test -z "$$(gofmt -l .)" || (echo "❌ Unformatted Go files detected; run 'make fmt' or 'gofmt -w ...'" && exit 1)
	@test -z "$$(GOWORK=off go mod tidy -diff)" || (echo "❌ go.mod/go.sum out of sync; run 'GOWORK=off go mod tidy'" && exit 1)
	@(cd pkg/gateway/client && test -z "$$(GOWORK=off go mod tidy -diff)") || (echo "❌ pkg/gateway/client/go.mod/go.sum out of sync; run '(cd pkg/gateway/client && GOWORK=off go mod tidy)'" && exit 1)
	go run ./cmd/catalog-sync -check
	@cd web && npx tsc --noEmit && node scripts/check-budget.mjs
	go test -race -count=1 ./cmd/...
	@echo "======================================================================"
	@echo "  GoRoute AI Gateway $(VERSION) — All Release Checks Passed!          "
	@echo "======================================================================"

# Read-only release gate checks for CI templates and Helm/K8s security posture.
# Unlike release-check, this target never regenerates source artifacts or runs gofmt -w.
release-gate-test:
	@echo "==> Validating release workflow gates, Docker hygiene, Compose, and Helm security hardening..."
	@sh -n tests/release/release_gate_test.sh
	@bash tests/release/release_gate_test.sh
	@bash tests/docker/docker_hygiene_test.sh
	@bash tests/deployment/compose_security_test.sh
	@bash tests/release/helm_security_test.sh
