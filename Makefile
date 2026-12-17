SHELL := /usr/bin/env bash
.PHONY: all build build-web build-server build-agent build-agent-lite test test-lite check-readonly snapshot clean

VERSION ?= dev
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo "unknown")
LDFLAGS := -s -w -X main.version=$(VERSION) -X main.commit=$(COMMIT)

all: build

build-web:
	npm --prefix web ci
	npm --prefix web run build

build-server: build-web
	mkdir -p dist
	CGO_ENABLED=0 go build -trimpath -ldflags="$(LDFLAGS)" -o dist/pit-viper-server ./cmd/server

build-agent:
	mkdir -p dist
	CGO_ENABLED=0 go build -trimpath -ldflags="$(LDFLAGS)" -o dist/pit-viper-agent ./cmd/agent

build-agent-lite:
	mkdir -p dist
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -tags lite,netgo -trimpath -ldflags="$(LDFLAGS)" -o dist/pit-viper-agent-lite ./cmd/agent

build: build-server build-agent build-agent-lite

test:
	go test -race -count=1 ./...
	$(MAKE) test-lite

test-lite:
	go test -race -tags lite,netgo -count=1 ./internal/agent/... ./internal/protocol/...

check-readonly:
	bash scripts/check-agent-readonly.sh

snapshot:
	goreleaser build --snapshot --clean

clean:
	rm -rf dist
