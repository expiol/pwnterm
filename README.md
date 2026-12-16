# AutoPentest Go

**A pure-CLI red-team automation agent that drives real security tooling, keeps engagement state in a local workspace, and ships an embedded adapter catalog for common offensive tooling.**

[English](README.md) · [简体中文](README.zh-CN.md)

[![Release](https://img.shields.io/github/v/release/expiol/autopentest-go?style=flat-square)](https://github.com/expiol/autopentest-go/releases/latest)
[![Go](https://img.shields.io/badge/Go-1.26%2B-00ADD8?style=flat-square&logo=go)](https://go.dev/)
[![Interface](https://img.shields.io/badge/interface-pure%20CLI-1e1e2e?style=flat-square)](#)
[![MCP](https://img.shields.io/badge/MCP-tools%20bridge-6c5ce7?style=flat-square)](#)
[![Tests](https://img.shields.io/badge/tests-go%20test%20.%2F...-2ea043?style=flat-square)](#development)

> [!WARNING]
> AutoPentest Go executes real commands and tools against real systems. Only test targets you are authorized to assess, and record the authorized scope in the engagement task.

![AutoPentest Go interactive CLI demo](docs/assets/autopentest-demo.gif)

## Why AutoPentest Go

Most agent CLIs are built for coding tasks. AutoPentest Go is built around the workflow of an actual red-team engagement:

- **Task-scoped execution** — every engagement is a task with a goal, authorized scope, assets, findings, evidence, traffic, reports and an exploration graph in local SQLite.
- **Real tooling, not just chat** — the agent runs shell commands, HTTP requests and installed security tools, and records reproducible findings through workspace tools.
- **Embedded adapter catalog** — 40 common red-team tool packs with operating guidance, install recipes, verification commands and safe usage patterns. Choose them manually or let the model recommend and install adapters during the conversation.
- **Two prompt templates** — `aggressive` for local/unrestricted models and `guarded` for commercial online models, selected automatically from the endpoint/model.
- **Built for long engagements** — 300k-character context budget with automatic compaction, preserved `tool_use`/`tool_result` pairing, workspace-authoritative summaries and manual `/compact` control.
- **Operator control** — permission modes, shell safety policy, approval gates for risky actions, scope expansion confirmation and plan mode.
- **Extensible** — MCP server tool bridge, OpenAI-compatible providers, built-in skills, progressive skill loading, sub-agents and goal mode.

## See it in action

### Dual prompt templates

`prompt-style=auto` detects local endpoints and self-hosted models (Ollama, vLLM, LM Studio, llama.cpp), and selects the guarded template for hosted commercial endpoints such as Anthropic, OpenAI, DeepSeek, Moonshot, Groq, Mistral, Bedrock, Vertex and others.

![Prompt templates](docs/assets/prompt-templates.svg)

### Embedded tool catalog

```bash
autopentest tools list web
autopentest tools show nuclei
autopentest tools install nuclei httpx ffuf
autopentest tools install nuclei --run --yes   # execute package-manager recipe
autopentest tools ai "external web assessment: subdomains, live hosts, vuln validation" --limit 5
```

![Tool catalog](docs/assets/tool-catalog.svg)

## Install

Requires **Go 1.26+** for building from source. Release binaries are published for macOS, Linux and Windows.

```bash
git clone https://github.com/expiol/autopentest-go.git
cd autopentest-go
make cli            # produces ./autopentest
# or
go install ./cmd/cli
```

Or download a prebuilt binary from [GitHub Releases](https://github.com/expiol/autopentest-go/releases/latest):

```bash
# macOS Apple Silicon example — replace the asset name for your OS/arch
curl -L -o autopentest \
  https://github.com/expiol/autopentest-go/releases/latest/download/autopentest-darwin-arm64
chmod +x autopentest
./autopentest version
```

## Quick start

```bash
# 1. Configure a provider profile
# Local / self-hosted (auto selects the aggressive template)
autopentest config set --profile local \
  --provider openai --base-url http://127.0.0.1:11434/v1 \
  --model qwen2.5-coder --prompt-style auto --default

# Hosted commercial example (DeepSeek official OpenAI-compatible API)
autopentest config set --profile deepseek \
  --provider openai --base-url https://api.deepseek.com/v1 \
  --api-key "$DEEPSEEK_API_KEY" --model deepseek-flash \
  --prompt-style auto --default

# 2. Browse and install tool adapters
autopentest tools list --category recon
autopentest tools show nuclei
autopentest tools install nuclei httpx ffuf

# 3. Create an authorized task and start a session
autopentest task create \
  --goal "Assess external attack surface of example.com" \
  --scope example.com
autopentest --task tsk_xxx

# 4. Or run non-interactively (JSON event stream is available for automation)
autopentest -p --json --task tsk_xxx --yes \
  "Enumerate subdomains and live web hosts, then validate high-value issues"

# 5. Export deliverables
autopentest report generate tsk_xxx --format markdown --out report.md
autopentest report generate tsk_xxx --format html --out report.html
autopentest report bundle tsk_xxx --out task.zip
```

Inside the interactive REPL:

```text
> /tools list recon
> /tools install nuclei
> /task create 'Assess example.com externally' scope=example.com
> /goal Complete the engagement with verified evidence
> /context
> /compact
> /report markdown
> /stats
```

## Update notifications

AutoPentest Go checks GitHub Releases for a newer version once per 24 hours and prints a notice to stderr when an update is available (without altering JSON stdout or blocking task execution):

```text
Update available: v3.0.4 (current v3.0.3)
Release: https://github.com/expiol/autopentest-go/releases/tag/v3.0.4
```

- Check results are cached in `~/.autopentest-go/update-check.json`; network failures are ignored.
- Disable checks and notices completely with `AUTOPENTEST_NO_UPDATE_CHECK=1` (or `AUTOPENTEST_UPDATE_CHECK=0`).

## Core concepts

| Concept | What it does |
| --- | --- |
| **Task** | One authorized engagement with goal, scope, category, status and workspace statistics. |
| **Workspace** | Local SQLite database (`~/.autopentest-go/platform.db`) storing tasks, assets, findings, retests, traffic, evidence, activity and exploration graph. |
| **Tool adapter** | A catalog pack rendered as `~/.autopentest-go/skills/<name>/SKILL.md` with install recipes and operating guidance. |
| **Prompt template** | `aggressive` or `guarded` operating posture; explicit configuration wins over auto-selection. |
| **Context budget** | Character-based budget (default 300,000) with automatic or manual compaction. |
| **Permission model** | Tool permission modes (`default`, `acceptEdits`, `bypassPermissions`, `plan`), Bash safety checks and approval prompts. |
| **MCP bridge** | Configured MCP servers are connected at session start; their tools are exposed to the agent as `mcp__<server>__<tool>`. |
| **Goal mode** | Stop-guard loop that keeps working until the model evaluator judges the goal complete or blocked. |

## Prompt templates

```bash
autopentest prompt styles                       # explain templates and auto-selection
autopentest prompt show --style aggressive      # preview local/unrestricted template
autopentest prompt show --style guarded         # preview online-model protective template
autopentest --prompt-style guarded -p "..."     # one-shot override
```

Auto-selection (`prompt-style=auto`):

| Condition | Template |
| --- | --- |
| `localhost` / `127.0.0.1` / `ollama` / `vllm` / LM Studio / `.local` endpoints | `aggressive` |
| Custom unknown OpenAI-compatible endpoints | `aggressive` |
| Hosted Anthropic / OpenAI / DeepSeek / Moonshot / Groq / Mistral / Silica / DashScope / OpenRouter etc. endpoints | `guarded` |
| Explicit `--prompt-style` or saved config | explicit value wins |

The guarded template keeps the same offensive objectives, but adds authorization framing, scope discipline, conservative request rates, evidence preservation, secret redaction and remediation context — while explicitly telling the model not to stall authorized in-scope proof-of-concept validation with redundant confirmation questions.

## Supported providers

| Provider | Configuration |
| --- | --- |
| Anthropic | `--provider anthropic --model claude-...` |
| OpenAI / OpenAI-compatible | `--provider openai --base-url <endpoint>/v1 --model <id>` |
| DeepSeek official API | `--provider openai --base-url https://api.deepseek.com/v1 --model deepseek-flash` (or `deepseek-v4-pro`) |
| Local Ollama / vLLM / LM Studio / llama.cpp | `--provider openai --base-url http://127.0.0.1:<port>/v1 --model <local-model>` |
| Bedrock / Vertex / Foundry | `--provider bedrock|vertex|foundry` (provider-specific environment/credentials) |

Credentials can also come from environment variables (`ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `OPENAI_BASE_URL`, `OPENAI_MODEL`, etc.). API keys are stored in `config.json` with `0600` permissions and masked in `config show`.

## CLI commands

| Command | Purpose |
| --- | --- |
| `autopentest [prompt]` | Interactive REPL (optionally with an initial prompt) |
| `autopentest -p "..."` | Non-interactive single run; `--json` emits JSON events |
| `autopentest config show/set/use/profiles/delete-profile` | Manage config and provider profiles |
| `autopentest tools list/search/show/install/uninstall/ai` | Browse, inspect and install tool adapters |
| `autopentest task list/create/show/scope` | Manage engagement tasks and authorized scope |
| `autopentest finding list` / `asset list` | Inspect findings and assets |
| `autopentest report generate/bundle/findings-csv` | Generate Markdown/HTML reports, CSV and ZIP bundles |
| `autopentest stats` | Workspace counters |
| `autopentest prompt show/styles` | Inspect prompt templates and auto-selection |
| `autopentest doctor` | Check config, workspace, catalog, adapters and binaries |
| `autopentest mcp list/tools` | Inspect MCP servers and available remote tools |
| `autopentest version` | Print version |

### Common flags

`--profile`, `--provider`, `--base-url`, `--api-key`, `--model`, `--prompt-style`, `--workflow`, `--permission-mode`, `--max-turns`, `--context-chars`, `--task`, `--session-id`, `--cwd`, `--yes`, `-p/--print`, `--json`, `-d/--debug`, `-v/--verbose`.

### REPL slash commands

`/help`, `/status`, `/model`, `/profile`, `/prompt`, `/mode`, `/permissions`, `/tools`, `/task`, `/finding`, `/report`, `/goal`, `/stats`, `/context [set <chars>]`, `/compact`, `/doctor`, `/clear`, `/exit`.

Workflow shortcuts: `/attack`, `/recon`, `/audit`, `/analysis`, `/report [prompt]`.

## Configuration and layout

```text
~/.autopentest-go/
├── config.json           provider profiles and CLI config (0600)
├── platform.db           engagement workspace: tasks/assets/findings/evidence/traffic/reports/activity
├── settings.json         legacy settings (kept for migration compatibility)
├── update-check.json     cached release check result (0600)
├── skills/               installed tool adapter SKILL.md files
├── tools/installed.json  adapter installation state
├── tools/catalog.d/      custom adapter packs (optional *.json)
├── mcp.json              MCP server configuration (optional)
└── scratchpad/           managed temporary directory
```

Environment variables: `ANTHROPIC_API_KEY`, `ANTHROPIC_BASE_URL`, `OPENAI_API_KEY`, `OPENAI_BASE_URL`, `OPENAI_MODEL`, `AUTOPENTEST_MODEL`, `AUTOPENTEST_PROMPT_STYLE`, `AUTOPENTEST_CONTEXT_CHARS`, `AUTOPENTEST_HOME`, `AUTOPENTEST_NO_UPDATE_CHECK`, `AUTOPENTEST_MCP_CONFIG`.

Context budget: default `300000` characters. Override with `autopentest config set --context-chars <n>`, `--context-chars`, `AUTOPENTEST_CONTEXT_CHARS` or `/context set <n>`. When a request approaches the budget, older messages are condensed into a summary while the newest complete tool-call sequence is preserved; `/context` shows usage and `/compact` forces a half-size pass. Conversation state is preserved across mid-session model/prompt/workflow/context-budget changes.

## Architecture

```text
cmd/cli/                 Cobra entry + subcommands (config/tools/task/report/prompt/doctor/mcp)
internal/
  cli/                   REPL, print mode, permission prompts, slash commands, diagnostics
  prompt/                two prompt templates and auto-selection
  catalog/               embedded adapter catalog, install state and SKILL.md rendering
  query/                 model <-> tool turn loop and context compaction
  agentloop/             single-turn model call and stop hooks
  api/                   Anthropic / OpenAI-compatible provider clients
  tools/                 built-in tools + workspace tools + catalog tools + MCP bridge
  platform/              engagement workspace domain (tasks/assets/findings/evidence/reports/graph)
  settings/              config.json and provider profiles
  services/              tool execution, result truncation, MCP client/manager
  state/ hooks/ tasks/   goal stop-guard, hooks, background sub-tasks
  update/                GitHub release update check with cache and disable switch
  utils/ storage/ types/ permissions, shell safety, filesystem layout, shared types
docs/ARCHITECTURE.md     design decisions and open-source references
docs/TOOL-CATALOG.md     adapter catalog authoring and inventory
```

The design references ARTEX, PentAGI, HexStrike AI, ProjectDiscovery tooling, pi-mono / pi coding agent, Shannon, CAI, OpenAI Codex CLI, opencode, Crush/Cline and GoReleaser. See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Development

```bash
make build      # go build ./cmd/... ./internal/...
make test       # full test suite
make check      # fmt-check + vet + test
make race       # race detector
make lint       # golangci-lint
make dist       # cross-compile 5 platforms into dist/ with checksums.txt
```

The suite includes black-box CLI E2E tests covering config/prompts/doctor, catalog install and custom recipes, workspace/report exports, scope enforcement, Bash approval, repeated long-task compaction, max-turns failure, sub-agents, plan mode, MCP tools, skill loading and update notifications.
