# AutoPentest Go - developer task runner.
#
# The module's own code lives under ./cmd, ./internal, ./app.go and ./main.go.
# Vendored third-party security tools under .agents/tool-repos carry their own
# go.mod files and are intentionally excluded from these targets.

GO            ?= go
GOLANGCI_LINT ?= golangci-lint
PKGS          := ./cmd/... ./internal/...
COVERPROFILE  ?= coverage.out

.DEFAULT_GOAL := help

.PHONY: help
help: ## Show this help.
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | \
		awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-16s\033[0m %s\n", $$1, $$2}'

.PHONY: build
build: ## Build all module packages.
	$(GO) build ./...

.PHONY: cli
cli: ## Build the CLI binary into ./autopentest-go.
	$(GO) build -o autopentest-go ./cmd/cli

.PHONY: fmt
fmt: ## Format all Go source in the module.
	$(GO) fmt $(PKGS)
	gofmt -w app.go main.go

.PHONY: fmt-check
fmt-check: ## Fail if any file is not gofmt-clean.
	@out=$$(gofmt -l app.go main.go internal cmd); \
	if [ -n "$$out" ]; then echo "gofmt needed on:"; echo "$$out"; exit 1; fi

.PHONY: vet
vet: ## Run go vet.
	$(GO) vet ./...

.PHONY: lint
lint: ## Run golangci-lint (install: make tools).
	$(GOLANGCI_LINT) run $(PKGS)

.PHONY: test
test: ## Run the test suite.
	$(GO) test ./... -count=1

.PHONY: race
race: ## Run the test suite with the race detector.
	$(GO) test ./... -count=1 -race

.PHONY: cover
cover: ## Run tests and write a coverage profile + HTML report.
	$(GO) test ./... -count=1 -coverprofile=$(COVERPROFILE)
	$(GO) tool cover -html=$(COVERPROFILE) -o coverage.html
	$(GO) tool cover -func=$(COVERPROFILE) | tail -1

.PHONY: check
check: fmt-check vet lint test ## Run the full local verification gate.

.PHONY: tools
tools: ## Install developer tooling (golangci-lint).
	$(GO) install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@latest

.PHONY: clean
clean: ## Remove build and coverage artifacts.
	rm -f autopentest-go autopentest-go-test $(COVERPROFILE) coverage.html
