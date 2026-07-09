# AutoPentest Go

[English](README.md) | [简体中文](README.zh-CN.md)

AutoPentest Go is an agentic assistant for **authorized** offensive-security and
security-engineering workflows: reconnaissance, attack-surface validation,
secure code review, incident triage, and report drafting.

It ships in two hosts that share the same agent core:

- **Wails desktop app** (`app.go` + `main.go`, with the UI in `frontend/`)
- **Cobra CLI** (`cmd/cli`)

The agent drives an LLM in a tool-use loop. It can execute local tools, edit
files, fetch web content, use LSP context, manage todos, invoke skills from
`.agents/skills/`, and coordinate background/sub-agent tasks behind an explicit
permission and bash-command security layer.

> Use this tool only against systems you are explicitly authorized to test.

## Highlights

- Shared agent loop for desktop, CLI, and headless/sub-agent runs.
- OpenAI-compatible and Anthropic provider support.
- Local permission model for shell commands and file/tool execution.
- Desktop session persistence, evidence capture, memory, and token-usage views.
- MCP, plugin, tool-repository, cron, worktree, and background-task plumbing.
- Developer gate with formatting, vet, tests, race tests, coverage, and linting.

## Architecture

```text
                       ┌───────────────────────────────┐
                       │   internal/agentloop           │
                       │  shared turn engine:           │
                       │  model calls, streaming,       │
                       │  tool-use extraction,          │
                       │  tool schema conversion,       │
                       │  stop-hook evaluation          │
                       └───────────────┬───────────────┘
              ┌────────────────────────┼────────────────────────┐
              │                        │                        │
   internal/cli + internal/ui   internal/desktop       sub-agents / tool-repo
   Cobra + Bubble Tea           Wails service,         installers
   via internal/query           sessions, memory,
                                streaming UI events
              │                        │
              └──────────── internal/services: tool execution, compaction,
                            cron, worktrees, MCP, plugins, OAuth, API helpers ┘
```

Key packages:

- `internal/agentloop` - shared turn mechanics used by both hosts.
- `internal/api` - provider-neutral LLM client for Anthropic and
  OpenAI-compatible APIs.
- `internal/query` - CLI/headless conversation loop.
- `internal/desktop` - Wails-free desktop service: settings, sessions,
  permissions, MCP, streaming turns, tool repositories, background agents, and
  memory.
- `internal/tools` - built-in LLM tools: Bash, file read/write/edit/multi-edit,
  glob, grep, web fetch, todo, task-get, LSP, skill, and the tool registry.
- `internal/services` - tool execution, conversation compaction, cron,
  worktrees, plugins, notifications, MCP, OAuth, and API support packages.
- `internal/memory` - desktop persistent chat and long-term memory
  (SQLite/FTS/vector), context building, evidence extraction, and redaction.
- `internal/utils` - bash parsing, command-security analysis, permissions, git,
  and filesystem helpers.
- `internal/constants`, `internal/types`, `internal/hooks`, `internal/state`,
  `internal/tasks`, `internal/vim`, `internal/commands` - supporting domain
  types, prompts/configuration, lifecycle state, goal mode, task management, and
  terminal UI behavior.

## Requirements

- Go 1.26+
- Node.js for the desktop frontend
- Wails CLI for desktop development/builds
- Optional: `golangci-lint` for `make lint` / `make check`

## Quick start

```bash
# CLI
make cli
./autopentest-go --help

# Or run directly
go run ./cmd/cli --help

# Desktop development
cd frontend && npm install && cd ..
wails dev

# Desktop production build
wails build
```

## Configuration

Runtime settings can be provided through the desktop settings UI, local config,
or environment variables. Common environment variables:

- `ANTHROPIC_API_KEY`, `ANTHROPIC_BASE_URL`
- `OPENAI_API_KEY`, `OPENAI_BASE_URL`, `OPENAI_MODEL`
- `API_PROVIDER` / `LLM_PROVIDER`

Local runtime state is stored under `.autopentest-go/` and is intentionally
ignored by Git because it may contain API keys, local audit logs, chat history,
and machine-specific settings.

## Development workflow

```bash
make check    # fmt-check + vet + lint + test
make build    # go build ./...
make test     # go test ./...
make race     # go test -race ./...
make cover    # coverage profile + HTML report
make lint     # golangci-lint
make fmt      # gofmt / go fmt
make tools    # install golangci-lint
make clean    # remove local build/coverage artifacts
```

CI (`.github/workflows/ci.yml`) runs formatting, `go vet`, build, tests with
coverage, race tests, and `golangci-lint` on pushes and pull requests.

### Linting

Linting uses `golangci-lint` with `.golangci.yml`: `errcheck`, `govet`,
`ineffassign`, `staticcheck`, `unused`, `revive`, `gosec`, `misspell`,
`bodyclose`, and `errorlint`. `gosec` rules that are inherent to an authorized
local security tool are excluded with comments in the config rather than hidden
with inline suppressions.

## Repository hygiene

The repository is intended to keep source, tests, generated Wails bindings, and
build metadata, while excluding machine-local state and generated outputs.

Ignored examples:

- `.autopentest-go/` - local settings, API keys, audit logs, history, memory.
- `.agents/tool-repos/` and most `.agents/skills/` installs - local tool/skill
  clones managed outside the Go module.
- `frontend/node_modules/`, `frontend/dist/` - frontend dependencies/builds.
- `build/bin/`, root binaries, coverage files, and scan result JSON output.
- `.DS_Store`, editor files, `.env*`, keys, logs, and temporary files.

Before publishing or tagging a release, check:

```bash
git status --short --ignored
git grep -I -n -E 'sk-[A-Za-z0-9_-]{20,}|gh[pousr]_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}' -- .
```

## Project layout

```text
app.go, main.go        Wails desktop entrypoint
cmd/cli/               CLI entrypoint
internal/              application code and tests
frontend/              Wails/Vite desktop UI
frontend/wailsjs/      generated Wails JS/TS bindings tracked for the UI
.agents/               optional agent skills/tool metadata; local clones ignored
build/                 Wails app icons and platform metadata
.github/workflows/     CI configuration
```
