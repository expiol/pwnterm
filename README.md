<div align="center">

# AutoPentest Go

**An agentic security workspace for authorized offensive security and security engineering.**

A single tool-using LLM runtime, delivered as both a Wails desktop app and a Cobra CLI — the agent inspects code, runs local tooling, preserves evidence, coordinates background agents, and drafts findings under a local permission model.

[English](README.md)&nbsp;·&nbsp;[简体中文](README.zh-CN.md)

[![CI](https://github.com/expiol/autopentest-go/actions/workflows/ci.yml/badge.svg)](https://github.com/expiol/autopentest-go/actions/workflows/ci.yml)
![Go](https://img.shields.io/badge/Go-1.26%2B-00ADD8?logo=go&logoColor=white)
![Interface](https://img.shields.io/badge/interface-Desktop%20%2B%20CLI-6f42c1)
![Platform](https://img.shields.io/badge/platform-macOS%20·%20Windows%20·%20Linux-555)

<img src="docs/images/desktop-timeline.png" alt="AutoPentest Go desktop — interactive security validation timeline" width="880" />

</div>

> [!WARNING]
> AutoPentest Go executes commands and tools against real systems. Use it **only** on assets you own or are explicitly authorized to assess. You are responsible for staying within the scope of your engagement and applicable law.

---

## Table of contents

- [Highlights](#highlights)
- [Screenshots](#screenshots)
- [Interfaces](#interfaces)
- [Architecture](#architecture)
- [Installation](#installation)
- [Configuration](#configuration)
- [Tooling model](#tooling-model)
- [Development](#development)
- [Project layout](#project-layout)
- [Responsible use](#responsible-use)

## Highlights

- **Reconnaissance orchestration** — drive local CLIs and MCP tools for asset discovery, service validation, crawling, and screenshot workflows.
- **Attack-surface validation** — fold command output, web context, files, and LSP data into one interactive assessment loop.
- **Secure code review** — read and edit repository files, search symbols, trace implementation paths, and summarize security impact.
- **Incident triage** — collect context, preserve evidence, run repeatable checks, and keep investigation state across turns.
- **Report drafting** — turn session context and evidence into clear technical findings.
- **Governed execution** — every edit, external access, and tool call flows through a local permission model, sandbox policy, and audit log.
- **Extensible by design** — add skills from `.agents/skills/`, connect MCP servers, and manage local tool repositories.

## Screenshots

<table>
  <tr>
    <td width="50%" valign="top">
      <img src="docs/images/desktop-chat.png" alt="Session workspace" /><br />
      <sub><b>Session workspace</b> — slash-command workflows, streaming responses, and session history.</sub>
    </td>
    <td width="50%" valign="top">
      <img src="docs/images/desktop-evidence.png" alt="Evidence drawer" /><br />
      <sub><b>Evidence drawer</b> — findings captured mid-run with severity, source, and confidence.</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <img src="docs/images/desktop-permissions.png" alt="Permission and sandbox modes" /><br />
      <sub><b>Permission &amp; sandbox control</b> — approval modes, sandbox scope, and high-risk confirmation.</sub>
    </td>
    <td width="50%" valign="top">
      <img src="docs/images/desktop-mcp.png" alt="MCP server management" /><br />
      <sub><b>MCP servers</b> — connect Model Context Protocol servers that inject tools into every session.</sub>
    </td>
  </tr>
</table>

## Interfaces

AutoPentest Go ships two front ends over one shared runtime, so behavior, permissions, and persistence stay consistent whether you work in a window or a terminal.

### Desktop app

Built with [Wails](https://wails.io/) and a Vite-bundled vanilla TypeScript/JS frontend (no UI framework). It supports persistent chat sessions, streaming responses, attachments, permission prompts, evidence capture, memory management, token-usage views, cron tasks, MCP servers, and tool-repository management.

```bash
# Development (hot reload)
cd frontend && npm install && cd ..
wails dev            # or: make desktop-dev

# Production package
wails build          # or: make desktop-build
```

### CLI

The CLI lives in `cmd/cli` and supports both interactive and non-interactive (`--print`) modes.

```bash
make cli
./autopentest-go --help
```

```text
Usage:
  autopentest [flags] [prompt]
  autopentest [command]

Available Commands:
  completion  Generate the autocompletion script for the specified shell
  help        Help about any command
  mcp         MCP server management
  version     Print version information

Flags:
  -d, --debug                    Enable debug mode
  -m, --model string             Model to use (e.g., claude-sonnet-4-20250514 or gpt-4o)
      --permission-mode string   Permission mode (default, acceptEdits, bypassPermissions)
  -p, --print                    Print mode (non-interactive)
      --provider string          API provider to use (anthropic, openai)
  -v, --verbose                  Enable verbose output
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

## Architecture

The agent loop keeps model interaction separate from tool execution. Hosts (desktop and CLI) own UI and session behavior, while shared services handle permissions, compaction, MCP, plugins, worktrees, notifications, and persistence.

```text
             Desktop UI (Wails)          CLI / headless (Cobra)
                      \                    /
                       \                  /
                    ┌────────────────────────┐
                    │   internal/agentloop    │  model calls · streaming ·
                    │  shared turn engine     │  tool-use extraction ·
                    └────────────────────────┘  schema conversion · stop hooks
                                 │
      ┌───────────────┬──────────┼───────────┬────────────────┐
      ▼               ▼          ▼           ▼                ▼
 internal/api    internal/tools  internal/  internal/desktop  internal/memory
 Anthropic &     Bash · files ·  services   sessions ·        SQLite/FTS/vector
 OpenAI-compat   search · web ·  execution· settings ·        memory · evidence ·
 clients         LSP · skills ·  compaction permissions ·     redaction
                 tasks           · MCP ·    memory · events
                                 plugins ·
                                 cron · OAuth
```

## Installation

### Prerequisites

- **Go** 1.26+
- **Node.js** (for desktop builds)
- **Wails CLI** (for desktop builds) — `go install github.com/wailsapp/wails/v2/cmd/wails@latest`
- An **Anthropic** or **OpenAI-compatible** API key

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

## Configuration

Configure the runtime through the desktop settings UI, environment variables, or project-level config. The desktop **Model access** panel keeps provider, endpoint, model, and the tool-turn policy in one place.

<div align="center">
  <img src="docs/images/desktop-provider.png" alt="Model access / LLM provider settings" width="820" />
</div>

### Environment variables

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

### Project overrides

Project-level overrides can be placed in `.autopentest/project.json`:

```json
{
  "model": "claude-sonnet-4-20250514",
  "permissionMode": "default",
  "allowedTools": ["Read", "Grep", "Glob", "Bash", "WebFetch"],
  "ignorePatterns": ["frontend/node_modules", "frontend/dist"]
}
```

Application state is stored under `.autopentest-go/` and includes local settings, sessions, audit logs, memory, and evidence exports.

## Tooling model

AutoPentest Go is not a single scanner. It is a controlled agent runtime that can compose multiple security and engineering tools.

Built-in tools include:

- Shell execution through `Bash`
- File read, write, edit, glob, and grep tools
- Web fetch and context retrieval
- LSP-backed symbol and diagnostics support
- Todo, task, background-agent, and cron tools
- Skill discovery and execution
- MCP tools exposed as `mcp__*`

Skills live in `.agents/skills/`. Tool repositories can be installed and converted into local skills for repeatable workflows.

## Development

The root Wails package embeds `frontend/dist`, so fresh clones can run the backend checks without building desktop assets first:

```bash
make build     # build Go CLI/library packages
make test      # run tests that work without frontend/dist
make check     # fmt-check + vet + lint + test (full local gate)
```

To verify every Go package including the root desktop package, build the frontend assets first:

```bash
make test-all  # frontend-build, then go test ./...
```

Continuous integration runs build, tests (with coverage), the race detector, and `golangci-lint` on every push and pull request.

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

## Responsible use

AutoPentest Go is intended for authorized security work: penetration testing within a defined scope, defensive engineering, code review, and incident response on systems you control or are contracted to assess. Keep the permission model and sandbox enabled unless you fully understand the impact of disabling them, and retain the audit log as part of your engagement records.
