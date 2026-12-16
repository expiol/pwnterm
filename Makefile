# AutoPentest Go — pure CLI red-team automation.
#
# Runtime state (config, workspace DB, installed tool adapters, scratchpad)
# lives under ~/.autopentest-go and is intentionally kept outside this tree.

GO            ?= go
GOLANGCI_LINT ?= golangci-lint
GO_PACKAGES   ?= ./cmd/... ./internal/...
COVERPROFILE  ?= coverage.out

.DEFAULT_GOAL := help

.PHONY: help
help: ## Show this help.
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | \
		awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-14s\033[0m %s\n", $$1, $$2}'

.PHONY: build
build: ## Build all Go packages.
	$(GO) build $(GO_PACKAGES)

.PHONY: cli
cli: ## Build the CLI binary into ./autopentest.
	$(GO) build -o autopentest ./cmd/cli

.PHONY: install
install: ## Install the CLI with go install.
	$(GO) install ./cmd/cli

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

.PHONY: clean
clean: ## Remove build and coverage artifacts.
	rm -f autopentest autopentest-go $(COVERPROFILE) coverage.html
