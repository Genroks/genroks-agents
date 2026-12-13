GO ?= go
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo 0.0.0-dev)
COMMIT ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
LDFLAGS := -s -w -X github.com/Genroks/genroks-agents/internal/version.Version=$(VERSION) -X github.com/Genroks/genroks-agents/internal/version.Commit=$(COMMIT)

TARGETS := linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64

.PHONY: build test vet cross-vet fmt fmt-check cross dist check clean

## build: the agent for this machine, in bin/
build:
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o bin/genroks-agent ./cmd/genroks-agent

test:
	$(GO) test ./...

vet:
	$(GO) vet ./...

## cross-vet: type-check the macOS and Windows code from any machine
cross-vet:
	GOOS=darwin GOARCH=arm64 $(GO) vet ./...
	GOOS=windows GOARCH=amd64 $(GO) vet ./...

fmt:
	gofmt -w cmd internal

fmt-check:
	@test -z "$$(gofmt -l cmd internal)" || (echo "gofmt needed:"; gofmt -l cmd internal; exit 1)

## cross: build every release target into $(OUT) (default dist/)
OUT ?= dist
cross:
	@mkdir -p $(OUT)
	@for t in $(TARGETS); do \
		os=$${t%/*}; arch=$${t#*/}; ext=""; [ $$os = windows ] && ext=".exe"; \
		echo "build $$os/$$arch"; \
		CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o $(OUT)/genroks-agent-$$os-$$arch$$ext ./cmd/genroks-agent || exit 1; \
	done

## dist: everything the Genroks server publishes for installs (binaries, scripts, checksums). Built in
## dist.new and swapped in at the end, so a failed build never leaves a test server without files.
dist:
	rm -rf dist.new
	$(MAKE) --no-print-directory cross OUT=dist.new
	cp packaging/install.sh packaging/install.ps1 dist.new/
	echo "$(VERSION)" > dist.new/VERSION
	cd dist.new && sha256sum genroks-agent-* install.sh install.ps1 VERSION > SHA256SUMS
	rm -rf dist && mv dist.new dist
	@echo "dist/ is ready ($(VERSION))"

check: fmt-check vet cross-vet test

clean:
	rm -rf bin dist dist.new
