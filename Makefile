VERSION_FILE := $(shell tr -d '[:space:]' < VERSION)
VERSION      ?= v$(VERSION_FILE)
COMMIT       := $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
BUILD_DATE   := $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
IMAGE_REPO   ?= ghcr.io/executeid/ztre-agent
GO_IMAGE     ?= golang:1.26-alpine

LDFLAGS := -w -s \
	-X github.com/executeid/ztre/pkg/version.Version=$(VERSION) \
	-X github.com/executeid/ztre/pkg/version.Commit=$(COMMIT) \
	-X github.com/executeid/ztre/pkg/version.BuildDate=$(BUILD_DATE)

.PHONY: version test build docker-build

version:
	@echo "VERSION=$(VERSION) COMMIT=$(COMMIT) BUILD_DATE=$(BUILD_DATE)"

test:
	@if command -v go >/dev/null 2>&1; then \
		go test -race ./...; \
	else \
		docker run --rm -v $(CURDIR):/app -v ztre-gomod:/go/pkg/mod -w /app $(GO_IMAGE) go test ./...; \
	fi

build:
	CGO_ENABLED=0 go build -ldflags="$(LDFLAGS)" -o bin/ztre-agent ./cmd/ztre-agent

docker-build:
	docker build \
		--build-arg VERSION=$(VERSION) \
		--build-arg COMMIT=$(COMMIT) \
		--build-arg BUILD_DATE=$(BUILD_DATE) \
		-t $(IMAGE_REPO):$(VERSION) \
		-t ztre-agent:$(VERSION) \
		-f deploy/Dockerfile .
