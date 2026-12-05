#!/usr/bin/env bash
# Ensures live PostgreSQL 16 and Redis 8 dependencies are reachable before
# running strict integration, storage, or Playwright UI E2E commands.
#
# Behavior:
# - When GATEWAY_POSTGRES_DSN or GATEWAY_REDIS_ADDR is explicitly provided by
#   the caller (for example, GitHub Actions service containers on :5432/:6379),
#   waits up to 15s for the configured endpoint(s) and never touches Docker.
# - When neither is provided, checks localhost:15432 and localhost:16379. If
#   already running (e.g., via 'make test-live-up'), reuses them untouched. If
#   stopped and Docker Compose is available (and GATEWAY_AUTO_LIVE_DEPS != 0),
#   starts deployments/docker-compose.test.yml and tears down ONLY the services
#   started by this script on exit (unless GATEWAY_KEEP_LIVE_DEPS=1).
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
COMPOSE_FILE="${ROOT_DIR}/deployments/docker-compose.test.yml"

DEFAULT_PG_DSN="postgres://gateway:gateway@localhost:15432/aigateway_test?sslmode=disable"
DEFAULT_REDIS_ADDR="localhost:16379"

PRESERVE_DSN=0
STRICT_MODE=1

while [ "$#" -gt 0 ]; do
  case "$1" in
    --preserve-dsn)
      PRESERVE_DSN=1
      shift
      ;;
    --no-strict)
      STRICT_MODE=0
      shift
      ;;
    --)
      shift
      break
      ;;
    -*)
      echo "ERROR: unknown flag '$1' passed to scripts/with-live-deps.sh" >&2
      exit 2
      ;;
    *)
      break
      ;;
  esac
done

if [ "$#" -eq 0 ]; then
  echo "Usage: scripts/with-live-deps.sh [--preserve-dsn] [--no-strict] <command...>" >&2
  exit 2
fi

tcp_reachable() {
  local host="$1"
  local port="$2"

  if command -v python3 >/dev/null 2>&1; then
    python3 - "$host" "$port" <<'PY' >/dev/null 2>&1
import socket, sys
host, port = sys.argv[1], int(sys.argv[2])
try:
    with socket.create_connection((host, port), timeout=1.0):
        sys.exit(0)
except OSError:
    sys.exit(1)
PY
    return $?
  fi

  local probe_host="$host"
  if [ "$probe_host" = "localhost" ]; then
    probe_host="127.0.0.1"
  fi
  (exec 3<>"/dev/tcp/${probe_host}/${port}") >/dev/null 2>&1
}

wait_for_tcp() {
  local label="$1"
  local host="$2"
  local port="$3"
  local max_seconds="${4:-15}"
  local elapsed=0

  while [ "$elapsed" -lt "$max_seconds" ]; do
    if tcp_reachable "$host" "$port"; then
      return 0
    fi
    sleep 1
    elapsed=$((elapsed + 1))
  done

  echo "ERROR: ${label} is unreachable at ${host}:${port} after ${max_seconds}s." >&2
  return 1
}

parse_pg_host_port() {
  local dsn="$1"
  local authority="${dsn#*://}"
  authority="${authority%%/*}"
  authority="${authority%%\?*}"
  if [[ "$authority" == *"@"* ]]; then
    authority="${authority##*@}"
  fi
  local host="$authority"
  local port="5432"
  if [[ "$authority" == \[*\]* ]]; then
    host="${authority#\[}"
    host="${host%%\]*}"
    local rest="${authority#*\]}"
    if [[ "$rest" == :* ]]; then
      port="${rest#:}"
    fi
  elif [[ "$authority" == *:* ]]; then
    host="${authority%:*}"
    port="${authority##*:}"
  fi
  printf '%s %s\n' "${host:-localhost}" "${port:-5432}"
}

parse_redis_host_port() {
  local addr="$1"
  local host="$addr"
  local port="6379"
  if [[ "$addr" == \[*\]* ]]; then
    host="${addr#\[}"
    host="${host%%\]*}"
    local rest="${addr#*\]}"
    if [[ "$rest" == :* ]]; then
      port="${rest#:}"
    fi
  elif [[ "$addr" == *:* ]]; then
    host="${addr%:*}"
    port="${addr##*:}"
  fi
  printf '%s %s\n' "${host:-localhost}" "${port:-6379}"
}

STARTED_SERVICES=""

cleanup() {
  local rc=$?
  if [ -n "$STARTED_SERVICES" ] && [ "${GATEWAY_KEEP_LIVE_DEPS:-0}" != "1" ]; then
    echo "==> Stopping auto-provisioned test dependencies (${STARTED_SERVICES})..."
    # shellcheck disable=SC2086
    docker compose -f "$COMPOSE_FILE" rm -sfv $STARTED_SERVICES >/dev/null 2>&1 || true
    if [ -z "$(docker compose -f "$COMPOSE_FILE" ps -q 2>/dev/null || true)" ]; then
      docker compose -f "$COMPOSE_FILE" down -v >/dev/null 2>&1 || true
    fi
  fi
  exit "$rc"
}
trap cleanup EXIT INT TERM

EXPLICIT_PG=0
EXPLICIT_REDIS=0
if [ -n "${GATEWAY_POSTGRES_DSN:-}" ]; then
  EXPLICIT_PG=1
fi
if [ -n "${GATEWAY_REDIS_ADDR:-}" ]; then
  EXPLICIT_REDIS=1
fi

if [ "$EXPLICIT_PG" -eq 1 ] || [ "$EXPLICIT_REDIS" -eq 1 ]; then
  # Caller explicitly targeted external/CI services: verify readiness and never touch Docker.
  if [ "$EXPLICIT_PG" -eq 1 ]; then
    read -r PG_HOST PG_PORT <<EOF
$(parse_pg_host_port "$GATEWAY_POSTGRES_DSN")
EOF
    wait_for_tcp "PostgreSQL" "$PG_HOST" "$PG_PORT" 15 || {
      echo "Hint: verify GATEWAY_POSTGRES_DSN or start PostgreSQL before running strict tests." >&2
      exit 1
    }
  fi
  if [ "$EXPLICIT_REDIS" -eq 1 ]; then
    read -r REDIS_HOST REDIS_PORT <<EOF
$(parse_redis_host_port "$GATEWAY_REDIS_ADDR")
EOF
    wait_for_tcp "Redis" "$REDIS_HOST" "$REDIS_PORT" 15 || {
      echo "Hint: verify GATEWAY_REDIS_ADDR or start Redis before running strict tests." >&2
      exit 1
    }
  fi
else
  PG_UP=0
  REDIS_UP=0
  if tcp_reachable "127.0.0.1" "15432"; then
    PG_UP=1
  fi
  if tcp_reachable "127.0.0.1" "16379"; then
    REDIS_UP=1
  fi

  MISSING_SERVICES=""
  if [ "$PG_UP" -eq 0 ]; then
    MISSING_SERVICES="${MISSING_SERVICES} postgres-test"
  fi
  if [ "$REDIS_UP" -eq 0 ]; then
    MISSING_SERVICES="${MISSING_SERVICES} redis-test"
  fi
  MISSING_SERVICES="${MISSING_SERVICES# }"

  if [ -n "$MISSING_SERVICES" ]; then
    if [ "${GATEWAY_AUTO_LIVE_DEPS:-1}" = "0" ]; then
      echo "ERROR: Required live test dependencies are not reachable (localhost:15432 / localhost:16379) and GATEWAY_AUTO_LIVE_DEPS=0." >&2
      echo "Hint: run 'make test-live-up' first, unset GATEWAY_AUTO_LIVE_DEPS, or run 'make test-unit' for hermetic no-Docker tests." >&2
      exit 1
    fi
    if ! command -v docker >/dev/null 2>&1 || ! docker info >/dev/null 2>&1; then
      echo "ERROR: Required live test dependencies (PostgreSQL on :15432, Redis on :16379) are not running and Docker daemon is unavailable." >&2
      echo "Hint: start Docker Desktop / dockerd, provide GATEWAY_POSTGRES_DSN + GATEWAY_REDIS_ADDR, or run 'make test-unit' for hermetic no-Docker tests." >&2
      exit 1
    fi
    echo "==> Auto-starting isolated test dependencies (${MISSING_SERVICES}) via docker-compose.test.yml..."
    # shellcheck disable=SC2086
    docker compose -f "$COMPOSE_FILE" up -d --wait $MISSING_SERVICES
    STARTED_SERVICES="$MISSING_SERVICES"
  fi

  if [ "$PRESERVE_DSN" -eq 0 ]; then
    export GATEWAY_POSTGRES_DSN="$DEFAULT_PG_DSN"
  fi
  export GATEWAY_REDIS_ADDR="$DEFAULT_REDIS_ADDR"
fi

if [ "$STRICT_MODE" -eq 1 ]; then
  export GATEWAY_REQUIRE_LIVE_DEPS="${GATEWAY_REQUIRE_LIVE_DEPS:-1}"
fi

"$@"
