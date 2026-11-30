# syntax=docker/dockerfile:1
FROM golang:1.27-alpine AS builder
WORKDIR /src
COPY go.mod ./
COPY cmd/ ./cmd/
COPY internal/ ./internal/
COPY lab/ ./lab/

RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/dfir-replay ./cmd/dfir-replay && \
    CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/scenario-poisoning ./cmd/scenario-poisoning

FROM alpine:3.20
RUN apk add --no-cache sqlite ca-certificates && \
    adduser -D -u 10001 dfir
USER dfir
WORKDIR /work
COPY --from=builder /out/dfir-replay /usr/local/bin/dfir-replay
COPY --from=builder /out/scenario-poisoning /usr/local/bin/scenario-poisoning

ENTRYPOINT ["dfir-replay"]
CMD ["--help"]
