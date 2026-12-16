# AutoPentest Go

**A pure-CLI red-team automation and authorized penetration-testing agent.**

AutoPentest Go drives real security tooling through a tool-using LLM runtime, keeps engagement state (assets, findings, evidence, reports) in a local SQLite workspace, and ships an embedded catalog of tool adapters that can be installed manually or selected together with the model in conversation. Two system-prompt templates are provided: an aggressive template for local/unrestricted models and a guarded template for commercial online models.

[English](README.md) · [简体中文](README.zh-CN.md)

> [!WARNING]
> AutoPentest Go executes commands and tools against real systems. Only test targets you are authorized to assess, and record the authorized scope in the engagement task.

## Highlights

- **Red-team automation** — recon, fingerprinting, vulnerability validation, credential/AD enumeration, cloud/container auditing and reporting through one tool-calling loop.
- **Embedded tool adapter catalog** — 40 common red-team tool packs with adapter guidance, install recipes, verify commands and safe usage patterns (`internal/catalog/catalog.json`).
  - Manual selection: `autopentest tools list / show / install <name>`
  - AI-assisted selection: in chat the model can call `search_tool_catalog` / `install_tool_pack` (with confirmation); or use `autopentest tools ai "<goal>"`.
- **Two prompt templates**
  - `aggressive` — for local/unrestricted models: direct offensive operator posture, no disclaimer padding, persistent enumeration of alternative techniques.
  - `guarded` — for commercial online models (Claude/GPT/etc.): same goals, framed with authorization context, scope statements, approval gates before intrusive steps, conservative rates, evidence preservation and secret redaction.
  - `auto` selects from endpoint/model; override with `--prompt-style`, config, or `/prompt`.
- **Engagement workspace** — tasks, assets, findings, evidence, traffic, reports, activity timeline and exploration graph in `~/.autopentest-go/platform.db` (SQLite).
- **Scope enforcement** — `http_request` rejects out-of-scope targets; `add_task_scope` requires operator confirmation.
- **Permission model and audit** — permission modes, Bash safety checks, confirmation for risky actions, and plan mode.
- **Reports** — Markdown/HTML reports, findings CSV and ZIP bundles.
- **MCP** — connect configured MCP servers, expose their tools to the agent as `mcp__<server>__<tool>`, and inspect them (`autopentest mcp list|tools`).

## Install

Requires **Go 1.26+** and an Anthropic / OpenAI-compatible / local model endpoint.

```bash
git clone https://github.com/expiol/autopentest-go.git
cd autopentest-go
make cli            # produces ./autopentest
# or
go install ./cmd/cli
```

## Quick start

```bash
# 1. Configure a profile (Anthropic / OpenAI-compatible / local vLLM, Ollama, LM Studio)
autopentest config set --profile local \
  --provider openai --base-url http://127.0.0.1:11434/v1 \
  --model qwen2.5-coder --prompt-style auto --default
# Hosted commercial example
autopentest config set --profile cloud \
  --provider anthropic --model claude-sonnet-4-20250514 \
  --api-key "$ANTHROPIC_API_KEY" --default

# 2. Browse and install tool adapters
autopentest tools list --category web   # 或 autopentest tools list web
autopentest tools show nuclei
autopentest tools install nuclei httpx ffuf
autopentest tools install nuclei --run --yes   # also run the package-manager recipe

# 3. Create an authorized task and bind a session
autopentest task create --goal "Assess external attack surface of example.com" --scope example.com
autopentest --task tsk_xxx                      # interactive session

# 4. Non-interactive
autopentest -p --task tsk_xxx "Enumerate subdomains and live web hosts, then validate high-value issues"

# 5. AI-assisted adapter selection
autopentest tools ai "external web assessment: subdomains, live hosts, vuln validation" --limit 5 --run

# 6. Reports
autopentest report generate tsk_xxx --format markdown --out report.md
autopentest report bundle tsk_xxx --out task.zip
```

## Prompt templates

```bash
autopentest prompt styles                       # explanations + auto-selection rules
autopentest prompt show --style aggressive      # preview unrestricted/local template
autopentest prompt show --style guarded         # preview online-model protective template
autopentest --prompt-style guarded -p "..."     # one-shot override
```

Auto-selection (`prompt-style=auto`):

| Condition | Template |
| --- | --- |
| `localhost` / `127.0.0.1` / `ollama` / `vllm` / `LM Studio` endpoints | `aggressive` |
| Custom OpenAI-compatible endpoints | `aggressive` |
| Hosted Anthropic / OpenAI / Bedrock / Vertex models | `guarded` |
| Explicit `--prompt-style` or config | explicit value wins |

## CLI commands

| Command | Purpose |
| --- | --- |
| `autopentest [prompt]` | Interactive REPL (optionally with an initial prompt) |
| `autopentest -p "..."` | Non-interactive single run; `--json` emits JSON events |
| `autopentest config show/set/use/profiles` | Manage config and provider profiles |
| `autopentest tools list/search/show/install/uninstall/ai` | Browse/install tool adapters |
| `autopentest task list/create/show/scope` | Manage engagement tasks and scope |
| `autopentest finding list` / `asset list` | Inspect findings and assets |
| `autopentest report generate/bundle/findings-csv` | Generate/export reports |
| `autopentest stats` | Workspace counters |
| `autopentest prompt show/styles` | Inspect the two prompt templates |
| `autopentest doctor` | Check environment, config, adapters and binaries |
| `autopentest mcp list/tools` | Inspect MCP servers |

### Common flags

`--profile`, `--provider`, `--base-url`, `--api-key`, `--model`, `--prompt-style`, `--workflow`, `--permission-mode`, `--max-turns`, `--task`, `--session-id`, `--yes`, `-p/--print`, `--json`, `-v/--verbose`.

### REPL slash commands

`/help`, `/status`, `/model`, `/profile`, `/prompt`, `/mode`, `/permissions`, `/tools`, `/task`, `/finding`, `/report`, `/goal`, `/stats`, `/doctor`, `/clear`, `/exit`.

## Configuration and layout

Runtime data lives under `~/.autopentest-go/`:

```text
~/.autopentest-go/
├── config.json          provider profiles and CLI config (0600)
├── platform.db          engagement workspace: tasks/assets/findings/evidence/traffic/reports/activity
├── settings.json         legacy settings (kept for migration compatibility)
├── skills/              installed tool adapter SKILL.md files
├── tools/installed.json adapter installation state
├── tools/catalog.d/     custom adapter packs (optional *.json)
└── scratchpad/          managed temporary directory
```

Environment variables: `ANTHROPIC_API_KEY`, `ANTHROPIC_BASE_URL`, `OPENAI_API_KEY`, `OPENAI_BASE_URL`, `OPENAI_MODEL`, `AUTOPENTEST_MODEL`, `AUTOPENTEST_PROMPT_STYLE`, `AUTOPENTEST_HOME`.

## Architecture

```text
cmd/cli/                 Cobra entry + subcommands (config/tools/task/report/prompt/doctor/mcp)
internal/
  cli/                   REPL, print mode, permission prompts, slash commands, diagnostics
  prompt/                two prompt templates and auto-selection
  catalog/               embedded adapter catalog, install state and SKILL.md rendering
  query/                 model <-> tool turn loop
  agentloop/             single-turn model call and stop hooks
  api/                   Anthropic / OpenAI-compatible provider clients
  tools/                 built-in tools + workspace tools + catalog tools
  platform/              engagement workspace domain (tasks/assets/findings/evidence/reports/graph)
  settings/              config.json and provider profiles
  services/              tool execution, result truncation, MCP
  state/ hooks/ tasks/   goal stop-guard, hooks, background sub-tasks
  utils/ storage/ types/ permissions, shell safety, filesystem layout, shared types
docs/ARCHITECTURE.md     design decisions and open-source references
```

The design references ARTEX (exploration graph and scope model), PentAGI (autonomous pentest agent orchestration), HexStrike AI (tool adapter catalog), the ProjectDiscovery toolchain, and CLI agent runtimes such as Claude Code / opencode (tool-calling and permission model). See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Development

```bash
make build      # go build ./cmd/... ./internal/...
make test       # full test suite
make check      # fmt-check + vet + test
make race       # race detector
```
