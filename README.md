# AutoPentest Go

[English](README.md) | [简体中文](README.zh-CN.md)

AutoPentest Go is an agentic security workspace for authorized offensive
security and security engineering.

It provides a Wails desktop app and a Cobra CLI on top of the same tool-using
LLM runtime. The agent can inspect a codebase, run local tools, manage evidence,
coordinate background agents, and draft findings through a local permission
model.

> Use AutoPentest Go only on assets you own or are authorized to assess.

## What it does

- **Reconnaissance orchestration**: drive local CLIs and MCP tools for asset
  discovery, service validation, crawling, and screenshot workflows.
- **Attack-surface validation**: combine command output, web context, files, and
  LSP data into an interactive assessment loop.
- **Secure code review**: read and edit repository files, search symbols, inspect
  implementation paths, and summarize security impact.
- **Incident triage**: collect context, preserve evidence, run repeatable
  checks, and maintain investigation state.
- **Report drafting**: turn session context and evidence into clear technical
  findings.
- **Extensibility**: add skills from `.agents/skills/`, connect MCP servers, and
  manage local tool repositories.

## Interfaces

### Desktop app

The desktop app is built with Wails and a Vite-bundled vanilla TypeScript/JS
frontend (no UI framework).

It supports persistent chat sessions, streaming responses, attachments,
permission prompts, evidence capture, memory management, token usage views, cron
tasks, MCP servers, and tool repository management.

```bash
cd frontend && npm install && cd ..
wails dev
```

Or use the Makefile wrapper:

```bash
make desktop-dev
```

Build a production desktop package with:

```bash
wails build
```

Or:

```bash
make desktop-build
```

### CLI

The CLI is available from `cmd/cli` and supports interactive and print modes.

```bash
make cli
./autopentest-go --help
```

Examples:

```bash
# Start an interactive session
./autopentest-go

# Run a single prompt and print the result
./autopentest-go -p "Review this repository for command-injection risks"

# Select provider and model
./autopentest-go --provider openai --model gpt-4o -p "Summarize the exposed attack surface"

# Inspect configured MCP servers
./autopentest-go mcp list
```

## How it works

```text
Desktop UI / CLI
       │
       ▼
internal/agentloop
  model calls · streaming · tool-use extraction · schema conversion · stop hooks
       │
       ├── internal/api       Anthropic and OpenAI-compatible clients
       ├── internal/tools     Bash, files, search, web, LSP, skills, tasks
       ├── internal/services  execution, compaction, MCP, plugins, cron, OAuth
       ├── internal/desktop   sessions, settings, permissions, memory, events
       ├── internal/query     CLI and headless conversation engine
       └── internal/memory    SQLite/FTS/vector memory, evidence, redaction
```

The agent loop keeps model interaction separate from tool execution. Hosts
provide UI and session behavior, while shared services handle permissions,
compaction, MCP, plugins, worktrees, notifications, and persistence.

## Installation

### Prerequisites

- Go 1.26+
- Node.js
- Wails CLI for desktop builds
- An Anthropic or OpenAI-compatible API key

### Build from source

```bash
git clone https://github.com/expiol/autopentest-go.git
cd autopentest-go
make cli
```

Run without building:

```bash
go run ./cmd/cli --help
```

### Developer checks

The root Wails package embeds `frontend/dist`, so fresh clones can run the
backend checks without building desktop assets first:

```bash
make build
make test
```

To verify every Go package including the root desktop package, build the
frontend assets first:

```bash
make test-all
```

## Configuration

Configure the runtime through the desktop settings UI, environment variables, or
project-level config.

| Variable | Purpose |
| --- | --- |
| `ANTHROPIC_API_KEY` | Anthropic API key |
| `ANTHROPIC_BASE_URL` | Custom Anthropic-compatible endpoint |
| `OPENAI_API_KEY` | OpenAI or OpenAI-compatible API key |
| `OPENAI_BASE_URL` | OpenAI-compatible endpoint |
| `OPENAI_MODEL` | Default OpenAI-compatible model |
| `AUTOPENTEST_MODEL` | Default model override |
| `API_PROVIDER`, `LLM_PROVIDER`, `AI_PROVIDER` | Provider selection |
| `AUTOPENTEST_PERMISSION_MODE` | Tool permission mode |
| `AUTOPENTEST_VERBOSE`, `AUTOPENTEST_DEBUG` | Runtime diagnostics |

Project overrides can be placed in `.autopentest/project.json`:

```json
{
  "model": "claude-sonnet-4-20250514",
  "permissionMode": "default",
  "allowedTools": ["Read", "Grep", "Glob", "Bash", "WebFetch"],
  "ignorePatterns": ["frontend/node_modules", "frontend/dist"]
}
```

Application state is stored under `.autopentest-go/`. This includes local
settings, sessions, audit logs, memory, and evidence exports.

## Tooling model

AutoPentest Go is not a single scanner. It is a controlled agent runtime that
can use multiple security and engineering tools.

Built-in tools include:

- Shell execution through `Bash`
- File read, write, edit, glob, and grep tools
- Web fetch and context retrieval
- LSP-backed symbol and diagnostics support
- Todo, task, background-agent, and cron tools
- Skill discovery and execution
- MCP tools exposed as `mcp__*`

Skills live in `.agents/skills/`. Tool repositories can be installed and
converted into local skills for repeatable workflows.

## Project layout

```text
app.go, main.go        Wails desktop entry points
cmd/cli/               Cobra CLI entry point
internal/agentloop/    shared turn engine
internal/api/          model provider clients
internal/tools/        built-in tool implementations
internal/services/     execution, MCP, plugins, cron, OAuth, worktrees
internal/desktop/      desktop service layer
internal/query/        CLI/headless conversation loop
internal/memory/       memory, evidence, retrieval, redaction
frontend/              Wails/Vite desktop frontend
frontend/wailsjs/      generated Wails bindings
.agents/               optional skills and tool metadata
```
