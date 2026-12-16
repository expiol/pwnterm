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
- **Three provider-tiered prompt templates** — `aggressive` for local/unrestricted models, `relaxed` for China/regional providers (DeepSeek/Kimi/Qwen/GLM/...), and `guarded` for GPT/Claude and other global hosted models, selected automatically.
- **Provider onboarding, retry and fallback** — `autopentest setup` wizard, pi-style retry/backoff (`Retry-After`, `x-should-retry`, exponential delays), quota/auth/model fallback across ordered profiles, and provider-level HTTP retries.
- **Built for long engagements** — 300k-character context budget with automatic compaction, preserved `tool_use`/`tool_result` pairing, workspace-authoritative summaries and manual `/compact` control.
- **Operator control** — permission modes, shell safety policy, approval gates for risky actions, scope expansion confirmation and plan mode.
- **Extensible** — MCP server tool bridge, OpenAI-compatible providers, built-in skills, progressive skill loading, sub-agents and goal mode.

## See it in action

### Provider-tiered prompt templates

`prompt-style=auto` detects local endpoints and self-hosted models (Ollama, vLLM, LM Studio, llama.cpp) → `aggressive`; China/regional providers and model families (DeepSeek, Moonshot/Kimi, DashScope/Qwen, Zhipu/GLM, SiliconFlow, MiniMax, Baichuan, and Qwen/DeepSeek via gateways) → `relaxed`; GPT/Claude/Gemini/Groq/Mistral/Bedrock/Vertex and other global hosted models → `guarded`.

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

One-line install (macOS / Linux; downloads the matching release binary and verifies SHA-256):

```bash
curl -fsSL https://raw.githubusercontent.com/expiol/autopentest-go/main/scripts/install.sh | sh
```

Homebrew tap:

```bash
brew tap expiol/tap
brew install autopentest-go
```

npm package (downloads and verifies the platform binary during postinstall):

```bash
npm install -g autopentest-go
```

From source (requires Go 1.26+), or download an asset from [GitHub Releases](https://github.com/expiol/autopentest-go/releases/latest):

```bash
go install ./cmd/cli
# or: make cli
```

All three package channels expose the same bare command: `autopentest`. On first run without configuration it enters the provider onboarding wizard (`autopentest setup`) instead of failing with a missing API key.

## Quick start

```bash
# 1. Onboard a provider (interactive wizard: local / China / global list)
autopentest setup
# Non-interactive examples:
autopentest setup --provider deepseek --api-key "$DEEPSEEK_API_KEY" --yes
autopentest setup --provider ollama --profile local --yes
autopentest setup --list

# 2. Browse and install tool adapters
autopentest tools list --category recon
autopentest tools show nuclei
autopentest tools install nuclei httpx ffuf

# 3. Create an authorized task and start a session
autopentest task create \
  --goal "Assess external attack surface of example.com" \
  --scope example.com
autopentest --task tsk_xxx

# 4. Or run non-interactively (after setup) (JSON event stream is available for automation)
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

## Built-in agent tools

AutoPentest Go exposes **31 built-in agent tools** (plus whatever MCP tools are connected) and **40 adapter packs** in the embedded tool catalog. `autopentest tools builtin` lists the live agent tool surface with metadata (`--json` is machine-readable); `autopentest tools list` browses adapter packs.

| Group | Tools |
| --- | --- |
| Shell / files | `Bash`, `Read`, `Write`, `Edit`, `MultiEdit`, `Glob`, `Grep`, `WebFetch` |
| Planning / delegation | `TodoWrite`, `TaskGet`, `Agent`, `AskUserQuestion`, `EnterPlanMode`, `ExitPlanMode`, `Skill` |
| Catalog / adapters | `list_tool_catalog`, `search_tool_catalog`, `get_tool_pack`, `install_tool_pack` |
| Engagement workspace | `report_finding`, `insert_assets`, `list_findings`, `list_assets`, `record_fact`, `add_intent`, `update_intent`, `http_request`, `list_untested_assets`, `add_task_scope`, `record_retest`, `goal_met` |
| MCP bridge (dynamic) | `mcp__<server>__<tool>` for each connected remote tool |

The 40 catalog adapter packs cover recon (`subfinder`, `amass`, `dnsx`, `httpx`, `naabu`, `nmap`, `masscan`, `whatweb`, `wafw00f`), web (`katana`, `gau`, `ffuf`, `feroxbuster`, `gobuster`, `arjun`), vuln (`nuclei`, `nikto`, `dalfox`, `sqlmap`, `commix`, `jwt_tool`, `wpscan`, `testssl`), creds/AD (`hydra`, `netexec`, `impacket`, `enum4linux-ng`, `kerbrute`, `bloodhound-python`), cloud (`trivy`, `prowler`, `kube-hunter`, `scoutsuite`), exploit/util (`metasploit`, `searchsploit`, `curl`, `jq`, `interactsh-client`, `chisel`, `hashcat`). Adapter installs write `SKILL.md` guidance and optionally run verified package-manager recipes.

E2E coverage: black-box CLI tests drive real binaries, SQLite workspaces, mock model servers and local HTTP/MCP servers through the full engagement workflow (scope, Bash approval, findings/assets/facts/retests, compaction, sub-agents, plan mode, MCP tools, skill loading, setup, retry/fallback and terminal rendering). The tool inventory test asserts the complete 31-tool surface and metadata.

## Terminal experience

The interactive CLI follows Codex CLI / Claude Code conventions while keeping pipes and `--json` clean:

- Compact colored session banner with provider, model, endpoint, prompt posture, workflow, retry policy, task/scope and tool/adapter counts.
- Claude-style prompt and turn footer (`›`, turns/latency/cost/tokens).
- Tool cards with colored status icon, tool name + summarized input, duration and a collapsed output preview (`⎿`).
- Markdown-aware assistant styling for headings and fenced code blocks.
- Inline notices for retries, profile fallback, context compaction, goal stop-block and errors.
- Animated spinner on stderr while waiting for the model/tools (TTY only).
- Color controls: `AUTOPENTEST_COLOR=always|never|auto`, `NO_COLOR`, `AUTOPENTEST_PLAIN`; disable spinner with `AUTOPENTEST_NO_SPINNER=1`.
- Scriptable interactive slash input: `autopentest --repl < commands.txt` runs `/help`, `/status`, `/exit` etc. without being treated as a one-shot prompt.

## Core concepts

| Concept | What it does |
| --- | --- |
| **Task** | One authorized engagement with goal, scope, category, status and workspace statistics. |
| **Workspace** | Local SQLite database (`~/.autopentest-go/platform.db`) storing tasks, assets, findings, retests, traffic, evidence, activity and exploration graph. |
| **Tool adapter** | A catalog pack rendered as `~/.autopentest-go/skills/<name>/SKILL.md` with install recipes and operating guidance. |
| **Prompt template** | `aggressive` (local), `relaxed` (China/regional), or `guarded` (GPT/Claude/global); explicit configuration wins over auto-selection. |
| **Provider profile fallback** | Ordered profiles tried when the active provider fails with retryable, auth, quota or missing-model errors. |
| **Context budget** | Character-based budget (default 300,000) with automatic or manual compaction. |
| **Permission model** | Tool permission modes (`default`, `acceptEdits`, `bypassPermissions`, `plan`), Bash safety checks and approval prompts. |
| **MCP bridge** | Configured MCP servers are connected at session start; their tools are exposed to the agent as `mcp__<server>__<tool>`. |
| **Goal mode** | Stop-guard loop that keeps working until the model evaluator judges the goal complete or blocked. |

## Prompt templates

```bash
autopentest prompt styles                       # explain templates and auto-selection
autopentest prompt show --style aggressive      # local/unrestricted
autopentest prompt show --style relaxed         # China/regional providers
autopentest prompt show --style guarded         # GPT/Claude/global hosted models
autopentest --prompt-style relaxed -p "..."     # one-shot override
```

Auto-selection (`prompt-style=auto`):

| Condition | Template |
| --- | --- |
| Local endpoints (`localhost` / `127.0.0.1` / `ollama` / `vllm` / LM Studio / llama.cpp / `.local`) | `aggressive` |
| China providers/models: DeepSeek, Moonshot/Kimi, DashScope/Qwen, Zhipu/GLM, SiliconFlow, MiniMax, Baichuan (also Qwen/DeepSeek via OpenRouter) | `relaxed` |
| GPT/Claude/Gemini/Groq/Mistral/xAI/Cerebras/Together/Fireworks/Bedrock/Vertex/Foundry, or unknown OpenAI-compatible hosted endpoints | `guarded` |
| Explicit `--prompt-style` or saved profile value | explicit value wins |

`relaxed` keeps the direct offensive posture with lighter protective measures (scope/blast-radius line, conservative request rates, reproducible evidence, secret redaction, remediation context). `guarded` adds authorization framing and approval gates so strict online models do not refuse authorized in-scope PoC validation.

## Retry and provider fallback

Retry behavior follows pi's model: agent-level retries use exponential backoff; provider-level retries are off by default so quota/usage errors surface immediately and can switch to the next profile.

| Setting | Default | Notes |
| --- | --- | --- |
| `retry.enabled` / `--no-retry` | enabled | disable agent retries with `--no-retry` or `AUTOPENTEST_NO_RETRY=1` |
| `retry.maxRetries` | 3 | `AUTOPENTEST_RETRY_MAX` |
| `retry.baseDelayMs` | 2000 | `AUTOPENTEST_RETRY_BASE_DELAY_MS` |
| `retry.maxAgentDelayMs` | 60000 | `AUTOPENTEST_RETRY_MAX_DELAY_MS` |
| `retry.provider.maxRetries` | 0 | `--provider-retries` / `AUTOPENTEST_PROVIDER_MAX_RETRIES` |

- Retryable: `408`, `409`, `429`, `5xx`/`529`, transport/timeouts/stream interruptions, overloaded/capacity errors, and `x-should-retry: true`; `x-should-retry: false` wins.
- Non-retryable on the same provider: quota/billing/usage-limit errors, `401`/`403`, generic `400`; these may still trigger fallback.
- Delays honor `Retry-After-Ms`, `Retry-After` seconds or HTTP date, else exponential `baseDelayMs * 2^(attempt-1)` capped at `maxAgentDelayMs`.
- Fallback chains are ordered profile names (per profile `fallbacks` or `--fallbacks a,b` / `AUTOPENTEST_FALLBACK_PROFILES`). Events `auto_retry_start`, `auto_retry_end` and `model_fallback` appear in `--json` output and the active target updates for subsequent turns.
- Configure globally: `autopentest config set --retry-max 3 --retry-base-ms 2000 --retry-max-delay-ms 60000 --provider-retries 0`; override per run with `--retry-max`, `--retry-base-ms`, `--retry-max-delay-ms`, `--provider-retries`, `--no-retry`.

## Supported providers

`autopentest setup --list` shows the built-in catalog with category, default endpoint/model and expected environment variable.

| Category | Provider IDs | Underlying API |
| --- | --- | --- |
| Local | `ollama`, `vllm`, `lmstudio`, `llamacpp` | OpenAI-compatible localhost endpoints, key optional |
| China / regional | `deepseek`, `moonshot` (`kimi`), `dashscope` (`qwen`), `zhipu` (`glm`), `siliconflow`, `minimax`, `baichuan` | OpenAI-compatible, keys via `DEEPSEEK_API_KEY`, `MOONSHOT_API_KEY`, `DASHSCOPE_API_KEY`, `ZHIPU_API_KEY`, ... |
| Global hosted | `anthropic` (`claude`), `openai`, `gemini`, `openrouter`, `groq`, `mistral`, `xai`, `cerebras`, `together`, `fireworks`, `bedrock`, `vertex`, `foundry` | Anthropic or OpenAI-compatible; Bedrock/Vertex/Foundry use ambient credentials |

Provider IDs/aliases passed to `--provider` or `setup` resolve to the right API protocol, default endpoint and default model. Custom endpoints remain possible with `--provider openai|anthropic --base-url ... --model ...`. Credentials can come from environment variables or `autopentest setup` and are stored in `config.json` with `0600` permissions, masked in `config show`.

## CLI commands

| Command | Purpose |
| --- | --- |
| `autopentest setup` | Interactive provider onboarding (or non-interactive with `--provider`/`--api-key`/`--model`) |
| `autopentest [prompt]` | Interactive REPL (optionally with an initial prompt); first run auto-enters setup |
| `autopentest -p "..."` | Non-interactive single run; `--json` emits JSON events |
| `autopentest config show/set/use/profiles/delete-profile` | Manage config and provider profiles |
| `autopentest tools list/search/show/install/uninstall/ai` | Browse, inspect and install tool adapters |
| `autopentest tools builtin [--json]` | List the live agent tool surface (core, host, catalog, workspace, MCP) |
| `autopentest task list/create/show/scope` | Manage engagement tasks and authorized scope |
| `autopentest finding list` / `asset list` | Inspect findings and assets |
| `autopentest report generate/bundle/findings-csv` | Generate Markdown/HTML reports, CSV and ZIP bundles |
| `autopentest stats` | Workspace counters |
| `autopentest prompt show/styles` | Inspect prompt templates and auto-selection |
| `autopentest doctor` | Check config, workspace, catalog, adapters and binaries |
| `autopentest mcp list/tools` | Inspect MCP servers and available remote tools |
| `autopentest version` | Print version |

### Common flags

`--profile`, `--provider`, `--base-url`, `--api-key`, `--model`, `--prompt-style`, `--fallbacks`, `--no-retry`, `--retry-max`, `--retry-base-ms`, `--retry-max-delay-ms`, `--provider-retries`, `--workflow`, `--permission-mode`, `--max-turns`, `--context-chars`, `--task`, `--session-id`, `--cwd`, `--yes`, `--repl`, `-p/--print`, `--json`, `-d/--debug`, `-v/--verbose`.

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

Environment variables: `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `OPENAI_BASE_URL`, `ANTHROPIC_BASE_URL`, `OPENAI_MODEL`, `AUTOPENTEST_MODEL`, provider keys (`DEEPSEEK_API_KEY`, `MOONSHOT_API_KEY`, `DASHSCOPE_API_KEY`, `ZHIPU_API_KEY`, `SILICONFLOW_API_KEY`, `MINIMAX_API_KEY`, `BAICHUAN_API_KEY`, `GEMINI_API_KEY`, `OPENROUTER_API_KEY`, `GROQ_API_KEY`, `MISTRAL_API_KEY`, `XAI_API_KEY`, `CEREBRAS_API_KEY`, `TOGETHER_API_KEY`, `FIREWORKS_API_KEY`), `API_PROVIDER`, `AUTOPENTEST_PROMPT_STYLE`, `AUTOPENTEST_CONTEXT_CHARS`, `AUTOPENTEST_FALLBACK_PROFILES`, `AUTOPENTEST_RETRY_MAX`, `AUTOPENTEST_RETRY_BASE_DELAY_MS`, `AUTOPENTEST_RETRY_MAX_DELAY_MS`, `AUTOPENTEST_PROVIDER_MAX_RETRIES`, `AUTOPENTEST_NO_RETRY`, `AUTOPENTEST_NO_SETUP`, `AUTOPENTEST_COLOR`, `NO_COLOR`, `AUTOPENTEST_PLAIN`, `AUTOPENTEST_NO_SPINNER`, `AUTOPENTEST_HOME`, `AUTOPENTEST_NO_UPDATE_CHECK`, `AUTOPENTEST_MCP_CONFIG`.

Context budget: default `300000` characters. Override with `autopentest config set --context-chars <n>`, `--context-chars`, `AUTOPENTEST_CONTEXT_CHARS` or `/context set <n>`. When a request approaches the budget, older messages are condensed into a summary while the newest complete tool-call sequence is preserved; `/context` shows usage and `/compact` forces a half-size pass. Conversation state is preserved across mid-session model/prompt/workflow/context-budget changes.

## Architecture

```text
cmd/cli/                 Cobra entry + subcommands (setup/config/tools/task/report/prompt/doctor/mcp)
internal/
  cli/                   REPL, print mode, permission prompts, slash commands, diagnostics
  prompt/                three tiered prompt templates and auto-selection
  provider/              built-in provider catalog, aliases, category classification
  catalog/               embedded adapter catalog, install state and SKILL.md rendering
  query/                 model <-> tool turn loop, retry/fallback, context compaction
  agentloop/             single-turn model call and stop hooks
  api/                   Anthropic / OpenAI-compatible provider clients, retry classification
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

The suite includes black-box CLI E2E tests covering setup onboarding, config/prompts/doctor, catalog install and custom recipes, workspace/report exports, scope enforcement, Bash approval, repeated long-task compaction, retry/backoff and profile fallback, max-turns failure, sub-agents, plan mode, MCP tools, skill loading and update notifications.
