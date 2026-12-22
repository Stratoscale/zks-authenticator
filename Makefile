VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)

.PHONY: build test lint

build:
	go build -ldflags "-X main.version=$(VERSION)" -o bin/zks-authenticator ./cmd/zks-authenticator

test:
	go test -race ./...

lint:
	golangci-lint run ./...
