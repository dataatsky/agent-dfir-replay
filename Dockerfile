# syntax=docker/dockerfile:1
FROM golang:1.27-alpine3.21 AS builder

ARG VERSION=dev
ARG COMMIT=none
ARG BUILD_DATE=unknown

WORKDIR /src
COPY go.mod ./
COPY cmd/ ./cmd/
COPY internal/ ./internal/
COPY lab/ ./lab/

RUN CGO_ENABLED=0 GOOS=linux go build -trimpath \
    -ldflags="-s -w -X github.com/agent-dfir/dfir-replay/internal/cli.Version=${VERSION}" \
    -o /out/dfir-replay ./cmd/dfir-replay && \
    CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" \
    -o /out/scenario-poisoning ./cmd/scenario-poisoning

FROM alpine:3.21

ARG VERSION=dev
ARG COMMIT=none
ARG BUILD_DATE=unknown

LABEL org.opencontainers.image.title="agent-dfir-replay" \
      org.opencontainers.image.description="Non-deterministic AI Incident Reconstruction & Counterfactual Ablation for Multi-Agent Systems" \
      org.opencontainers.image.source="https://github.com/dataatsky/agent-dfir-replay" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${COMMIT}" \
      org.opencontainers.image.created="${BUILD_DATE}"

RUN apk add --no-cache sqlite ca-certificates && \
    adduser -D -u 10001 dfir

USER dfir
WORKDIR /work

COPY --from=builder /out/dfir-replay /usr/local/bin/dfir-replay
COPY --from=builder /out/scenario-poisoning /usr/local/bin/scenario-poisoning

EXPOSE 4318 8080 8090

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD ["/usr/local/bin/dfir-replay", "version"]

ENTRYPOINT ["dfir-replay"]
CMD ["--help"]
