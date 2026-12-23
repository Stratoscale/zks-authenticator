VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)

.PHONY: build test lint vulncheck snapshot

build:
	go build -ldflags "-X main.version=$(VERSION)" -o bin/zks-authenticator ./cmd/zks-authenticator

test:
	go test -race ./...

lint:
	golangci-lint run ./...

vulncheck:
	go run golang.org/x/vuln/cmd/govulncheck@v1.11.0 ./...

snapshot:
	goreleaser release --snapshot --clean
