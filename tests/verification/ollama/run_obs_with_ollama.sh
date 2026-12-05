#!/usr/bin/env bash
# Runs make test-obs-prod-docker with a Dockerized live Ollama container (qwen2.5:0.5b + all-minilm:latest)
# so Suite O6 (LiveRealOllamaOverTLS) AND Suite O6b (LiveRealGeminiOverTLS) execute with zero skips.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/../../.." && pwd)"
ENV_FILE="$ROOT_DIR/tests/verification/.env.local"
CONTAINER_NAME="${OLLAMA_DOCKER_CONTAINER:-goroute-ollama-live}"
VOLUME_NAME="${OLLAMA_DOCKER_VOLUME:-goroute-ollama-models}"
PURGE_VOLUME="${PURGE_OLLAMA_VOLUME:-0}"

ts() { date -u +%Y-%m-%dT%H:%M:%SZ; }
olog() { printf '[%s] [ollama-obs] %s\n' "$(ts)" "$*"; }

cleanup() {
  local rc=$?
  olog "stopping and removing Dockerized Ollama container $CONTAINER_NAME"
  docker rm -f "$CONTAINER_NAME" >/dev/null 2>&1 || true
  if [[ "$PURGE_VOLUME" == "1" ]]; then
    olog "removing Ollama model cache volume $VOLUME_NAME"
    docker volume rm -f "$VOLUME_NAME" >/dev/null 2>&1 || true
  fi
  exit "$rc"
}
trap cleanup EXIT INT TERM

# Ensure port 11434 is clean before binding Dockerized Ollama.
docker rm -f "$CONTAINER_NAME" >/dev/null 2>&1 || true

olog "starting ollama/ollama:latest container ($CONTAINER_NAME) bound to 127.0.0.1:11434 (volume=$VOLUME_NAME)"
docker run -d \
  --name "$CONTAINER_NAME" \
  -p 127.0.0.1:11434:11434 \
  -v "${VOLUME_NAME}:/root/.ollama" \
  ollama/ollama:latest >/dev/null

olog "waiting for Ollama API at http://127.0.0.1:11434/api/tags"
ready=0
for _ in $(seq 1 60); do
  if curl -fsS http://127.0.0.1:11434/api/tags >/dev/null 2>&1; then
    ready=1
    break
  fi
  sleep 1
done
if (( ready != 1 )); then
  olog "FAIL: Dockerized Ollama did not become ready within 60s"
  docker logs --tail=40 "$CONTAINER_NAME" >&2 || true
  exit 1
fi

for model in qwen2.5:0.5b all-minilm:latest; do
  olog "pulling compatible small model: $model"
  docker exec "$CONTAINER_NAME" ollama pull "$model"
done

olog "verifying installed Ollama models via /api/tags"
curl -fsS http://127.0.0.1:11434/api/tags | jq -r '.models[].name'

if [[ -f "$ENV_FILE" ]] && git -C "$ROOT_DIR" check-ignore -q "$ENV_FILE"; then
  # shellcheck disable=SC1090
  set -a; source "$ENV_FILE"; set +a
  olog "loaded live Gemini env mirror from $ENV_FILE for Suite O6b"
fi

export OBS_LIVE_OLLAMA_BASE_URL="https://fixtures.prod.test:20443/ollama-live"
olog "running make test-obs-prod-docker with OBS_LIVE_OLLAMA_BASE_URL=$OBS_LIVE_OLLAMA_BASE_URL"
(cd "$ROOT_DIR" && unset COMPOSE_PROJECT_NAME && make test-obs-prod-docker)
olog "PASS: Docker OTLP observability suites (O0-O6 and O6b) completed with live Dockerized Ollama"
