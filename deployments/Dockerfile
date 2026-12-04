# syntax=docker/dockerfile:1
# Note: Frontend Operator UI assets are compiled and verified via 'make ui-build'
# and embedded directly into the Go binary from internal/ui/dist via go:embed.
# This keeps the container build fast, deterministic, reproducible, and free of Node.js toolchain overhead.
# Base images are digest-pinned to multi-arch OCI index digests. Bump them only via a
# reviewed dependency-update PR (Renovate/Dependabot) that resolves the new index digest
# with `docker buildx imagetools inspect <image>:<tag>`; never float tags.
FROM --platform=$BUILDPLATFORM golang:1.27-alpine@sha256:70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280 AS builder
ENV GOTOOLCHAIN=local CGO_ENABLED=0
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG TARGETOS
ARG TARGETARCH
ARG VERSION=v0.3.4
ARG COMMIT=dev
ARG BUILD_DATE=unknown
RUN CGO_ENABLED=0 GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH} go build -trimpath \
  -ldflags="-s -w -X main.version=${VERSION} -X main.commit=${COMMIT} -X main.date=${BUILD_DATE}" \
  -o /out/ai-gateway ./cmd/gateway

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
LABEL org.opencontainers.image.title="GoRoute AI Gateway" \
      org.opencontainers.image.description="Ultra-fast, lightweight AI Gateway, MCP Hub, and A2A Router in 100% Pure Go with Embedded Operator Web UI" \
      org.opencontainers.image.url="https://github.com/goroute-ai/ai-gateway-go" \
      org.opencontainers.image.source="https://github.com/goroute-ai/ai-gateway-go" \
      org.opencontainers.image.licenses="Apache-2.0"
WORKDIR /app
COPY --from=builder /out/ai-gateway /app/ai-gateway
COPY configs/config.yaml /app/configs/config.yaml
COPY migrations /app/migrations
EXPOSE 8080
ENTRYPOINT ["/app/ai-gateway"]
CMD ["-config", "/app/configs/config.yaml"]
