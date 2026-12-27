ARG NODE_VERSION=26
ARG GO_VERSION=1.27
ARG UI_SOURCE=ui-builder

FROM --platform=$BUILDPLATFORM node:${NODE_VERSION}-bookworm-slim AS ui-builder
WORKDIR /src/ui
COPY api/openapi.yaml /src/api/openapi.yaml
COPY ui/package.json ui/package-lock.json ./
RUN npm ci
COPY ui/ ./
RUN npm run build

FROM scratch AS ui-prebuilt
COPY ui/build /src/ui/build

FROM ${UI_SOURCE} AS ui-assets

FROM --platform=$BUILDPLATFORM golang:${GO_VERSION}-bookworm AS go-builder
WORKDIR /src
ARG TARGETOS=linux
ARG TARGETARCH
COPY go.mod go.sum ./
RUN go mod download
COPY cmd/ ./cmd/
COPY internal/ ./internal/
COPY api/ ./api/
COPY ui/embed.go ./ui/embed.go
COPY --from=ui-assets /src/ui/build ./ui/build
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -ldflags="-s -w" -o /out/latticeve ./cmd/latticeve

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates \
        ovn-common \
    && rm -rf /var/lib/apt/lists/*
RUN groupadd --system --gid 10001 latticeve \
    && useradd --system --uid 10001 --gid latticeve --home-dir /var/lib/latticeve --shell /usr/sbin/nologin latticeve \
    && install -d -o latticeve -g latticeve -m 0750 /var/lib/latticeve /var/lib/latticeve/templates /etc/latticeve /etc/latticeve/pki
COPY --from=go-builder /out/latticeve /usr/local/bin/latticeve

USER latticeve:latticeve
EXPOSE 8080 8443
VOLUME ["/var/lib/latticeve", "/etc/latticeve"]
ENTRYPOINT ["/usr/local/bin/latticeve"]
CMD ["serve"]
