# PwnTerm — pure CLI red-team automation.
#
# Runtime state (config, workspace DB, installed tool adapters, scratchpad)
# lives under ~/.pwnterm and is intentionally kept outside this tree.

GO            ?= go
GOLANGCI_LINT ?= golangci-lint
GO_PACKAGES   ?= ./cmd/... ./internal/...
COVERPROFILE  ?= coverage.out
VERSION       ?= $(shell git describe --tags --always --dirty 2>/dev/null | sed 's/^v//' || echo dev)

.DEFAULT_GOAL := help

.PHONY: help
help: ## Show this help.
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | \
		awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-14s\033[0m %s\n", $$1, $$2}'

.PHONY: build
build: ## Build all Go packages.
	$(GO) build $(GO_PACKAGES)

.PHONY: cli
cli: ## Build the CLI binary into ./pwnterm.
	$(GO) build -o pwnterm ./cmd/pwnterm

.PHONY: install
install: ## Install the CLI with go install.
	$(GO) install ./cmd/pwnterm

.PHONY: fmt
fmt: ## Format all Go source.
	$(GO) fmt $(GO_PACKAGES)

.PHONY: fmt-check
fmt-check: ## Fail if any file is not gofmt-clean.
	@out=$$(gofmt -l internal cmd); \
	if [ -n "$$out" ]; then echo "gofmt needed on:"; echo "$$out"; exit 1; fi

.PHONY: vet
vet: ## Run go vet.
	$(GO) vet $(GO_PACKAGES)

.PHONY: lint
lint: ## Run golangci-lint.
	$(GOLANGCI_LINT) run $(GO_PACKAGES)

.PHONY: test
test: ## Run the test suite.
	$(GO) test $(GO_PACKAGES) -count=1

.PHONY: eval
eval: ## Run the deterministic eval suite (mock provider, no API key needed).
	$(GO) test ./internal/cli -run 'TestEval' -count=1
	$(GO) test ./cmd/pwnterm -run 'TestCLIEndToEnd' -count=1
	$(GO) test ./internal/query -run 'TestTraceV2' -count=1

.PHONY: eval-real
eval-real: cli ## Run the real-provider E2E eval (consumes API tokens; uses ~/.pwnterm/config.json).
	python3 scripts/eval/run_e2e.py --binary ./pwnterm --scenarios all --config $$HOME/.pwnterm/config.json

.PHONY: eval-lab
eval-lab: ## Run offline tests for the multi-agent lab/scoring harness (no API key).
	python3 -m unittest scripts.eval.test_kestrel_lab scripts.eval.test_compare_agents scripts.eval.test_native_score

.PHONY: race
race: ## Run the test suite with the race detector.
	$(GO) test $(GO_PACKAGES) -count=1 -race

.PHONY: cover
cover: ## Run tests and write a coverage profile + HTML report.
	$(GO) test $(GO_PACKAGES) -count=1 -coverprofile=$(COVERPROFILE)
	$(GO) tool cover -html=$(COVERPROFILE) -o coverage.html
	$(GO) tool cover -func=$(COVERPROFILE) | tail -1

.PHONY: check
check: fmt-check vet test ## Run the local verification gate.

.PHONY: tools
tools: ## Install developer tooling (golangci-lint).
	$(GO) install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@latest

.PHONY: web-ui
web-ui: ## Build the on-demand React Kanban & Evidence Vault Web UI bundle.
	npm --prefix web-ui ci
	npm --prefix web-ui run build

.PHONY: dist
dist: web-ui ## Cross-compile release binaries + web bundle into ./dist with checksums.
	rm -rf dist && mkdir -p dist
	COPYFILE_DISABLE=1 tar -czf dist/pwnterm-web-ui.tar.gz -C web-ui/dist .
	@for target in darwin/amd64 darwin/arm64 linux/amd64 linux/arm64 windows/amd64; do \
		os=$${target%/*}; arch=$${target#*/}; ext=""; \
		if [ "$$os" = "windows" ]; then ext=".exe"; fi; \
		out="dist/pwnterm-$$os-$$arch$$ext"; \
		echo "building $$out"; \
		CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch go build -trimpath -ldflags "-s -w -X main.version=$(VERSION)" -o "$$out" ./cmd/pwnterm || exit 1; \
	done
	cd dist && shasum -a 256 pwnterm-* > checksums.txt

.PHONY: clean
clean: ## Remove build, dist and coverage artifacts.
	rm -rf pwnterm $(COVERPROFILE) coverage.html dist
