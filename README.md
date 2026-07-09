# AutoPentest Go

AutoPentest Go is an agentic assistant for **authorized** offensive-security work
(reconnaissance, attack-surface validation, secure code review, incident triage,
and reporting). It ships in two forms that share the same agent core:

- a **Wails desktop app** (`app.go` + `main.go`, embedding `frontend/dist`), and
- a **Cobra CLI** (`cmd/cli`).

The agent drives an LLM in a tool-use loop, executing local tools (shell, file
edits, search, web fetch, LSP) and skills discovered from `.agents/skills/`,
under a permission and bash-security layer.

> Use this tool only against systems you are explicitly authorized to test.

## Architecture

```
                       ┌───────────────────────────────┐
                       │   internal/agentloop           │
                       │  shared turn engine:            │
                       │  model call (stream/blocking),  │
                       │  tool-use extraction,           │
                       │  tool -> API schema conversion, │
                       │  stop-hook evaluation           │
                       └───────────────┬───────────────┘
              ┌────────────────────────┼────────────────────────┐
              │                        │                         │
   internal/cli + internal/ui   internal/desktop        sub-agents / tool-repo
   (Cobra + Bubble Tea)         (Wails Service, memory,  installers
   via internal/query           streaming UI events)
              │                        │
              └──────────── internal/services (tool execution, compaction,
                            cron, worktrees, MCP, LSP) + internal/api (LLM) ┘
```

Key packages (all under `internal/`, plus the LLM client in `internal/api`):

- `agentloop` - the shared turn mechanics used by both hosts.
- `api` - provider-neutral LLM client (Anthropic / OpenAI-compatible).
- `query` - the `QueryEngine` conversation loop (CLI + headless sub-agents).
- `desktop` - Wails-free desktop `Service`: settings, sessions, permissions,
  MCP, streaming turns, tool repositories, background agents, memory.
- `tools` - built-in LLM tools (Bash, file read/write/edit/multi-edit, glob,
  grep, web fetch, todo, task-get, LSP, skill) and the tool `Registry`.
- `services` - tool execution, conversation compaction, cron, worktrees,
  plugins, notifications, and the `mcp` / `api` / `oauth` sub-packages.
- `memory` - desktop persistent chat + long-term memory (SQLite/FTS/vector),
  context building, and LLM-based memory/evidence extraction.
- `utils` - bash parsing and command-security analysis, permissions, git, files.
- `constants`, `types`, `hooks`, `state`, `tasks`, `vim`, `commands` - supporting
  configuration, domain types, event hooks, goal mode, task lifecycle, and the
  terminal UI's vim-mode input.

Vendored third-party security tools live under `.agents/tool-repos/` and carry
their own `go.mod`; they are not part of this module and are excluded from the
build, lint, and test targets.

## Requirements

- Go 1.26+
- For the desktop app: the [Wails](https://wails.io) toolchain and Node.js
  (to build `frontend/`).

## Build & run

```bash
# CLI
make cli                 # builds ./autopentest-go
./autopentest-go --help

# or directly
go run ./cmd/cli --help

# Desktop (requires the Wails CLI)
wails dev                 # hot-reload development
wails build               # production build
```

### Configuration

The LLM provider, model, API key, and base URL are read from settings and
environment variables. Common variables:

- `ANTHROPIC_API_KEY`, `ANTHROPIC_BASE_URL`
- `OPENAI_API_KEY`, `OPENAI_BASE_URL`, `OPENAI_MODEL`
- `API_PROVIDER` / `LLM_PROVIDER` to force a provider

## Development workflow

```bash
make check    # fmt-check + vet + lint + test (the local gate)

make build    # go build ./...
make test     # go test ./...
make race     # go test -race ./...
make cover    # coverage profile + HTML report
make lint     # golangci-lint
make fmt      # gofmt / go fmt
make tools    # install golangci-lint
```

CI (`.github/workflows/ci.yml`) runs the same gate on every push and pull
request: formatting, `go vet`, build, tests with coverage, a race-detector test
job, and `golangci-lint`.

### Linting

Linting uses `golangci-lint` (config in `.golangci.yml`): `errcheck`, `govet`,
`ineffassign`, `staticcheck`, `unused`, `revive`, `gosec`, `misspell`,
`bodyclose`, and `errorlint`. Several `gosec` rules that are inherent to an
authorized offensive-security tool (for example running user-authorized shell
commands) are excluded with justification in the config rather than suppressed
inline.

## Layout

```
app.go, main.go        Wails desktop entrypoint
cmd/cli                CLI entrypoint
internal/              application code (see Architecture)
frontend/              desktop UI (Wails + web assets)
.agents/               skills and vendored tool repositories (git-ignored)
build/                 Wails build assets
```
