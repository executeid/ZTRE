# Build Stage
FROM golang:1.26-alpine AS builder

ARG VERSION=v0.5.0
ARG COMMIT=unknown
ARG BUILD_DATE=unknown

WORKDIR /app

# Copy dependency manifests
COPY go.mod go.sum ./
RUN go mod download

# Copy source code
COPY . .

# Build static binary with injected version metadata
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build \
    -ldflags="-w -s -X github.com/executeid/ztre/pkg/version.Version=${VERSION} -X github.com/executeid/ztre/pkg/version.Commit=${COMMIT} -X github.com/executeid/ztre/pkg/version.BuildDate=${BUILD_DATE}" \
    -o /ztre-agent ./cmd/ztre-agent

# Runtime Stage
FROM gcr.io/distroless/static:nonroot

WORKDIR /
COPY --from=builder /ztre-agent /ztre-agent
COPY config/ /config/

USER 65532:65532

ENTRYPOINT ["/ztre-agent"]
