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

- **Codex/Claude-style terminal session** — run bare `autopentest`, type `/` for an inline command palette, open dedicated full-screen picker pages for `/model`, `/provider`, `/prompt`, `/permissions`, `/profile` and `/mode`, compose multi-line prompts, queue follow-up messages while a turn runs, interrupt with Esc/Ctrl+C and recall persistent input history without leaving the session.
- **Task-scoped execution** — every engagement is a task with a goal, authorized scope, assets, findings, evidence, traffic, reports and an exploration graph in local SQLite.
- **Real tooling** — the agent runs shell commands, HTTP requests and installed security tools, and records reproducible findings through workspace tools.
- **Embedded adapter catalog** — 40 common red-team tool packs with operating guidance, install recipes and verification commands; install manually or let the model recommend adapters in conversation.
- **Three provider-tiered prompt templates** — `aggressive` for local/unrestricted models, `relaxed` for China/regional providers, `guarded` for GPT/Claude/global hosted models; selected automatically by provider category.
- **Retry and profile fallback** — pi-style retry classification/backoff (`Retry-After`, `x-should-retry`), quota/auth/model fallback across ordered profiles, and optional provider-level HTTP retries.
- **Built for long engagements** — 300k-character context budget with automatic compaction, preserved tool-call pairing, workspace-authoritative summaries and `/compact`.
- **Operator control** — permission modes, Bash safety checks, approval gates, scope expansion confirmation, plan mode, MCP tool bridge and progressive skill loading.

## Terminal experience

Bare `autopentest` starts the interactive session directly (no mandatory setup wizard). The boxed banner summarizes provider/model/endpoint, prompt posture, retry policy, active task/scope and tool adapters; the composer keeps a shortcut bar visible under the input. Type `/` to open the palette; arrow keys select, Tab completes, Enter runs and Esc closes:

```text
╭─ AutoPentest Go v3.4.1 ──────────────────────────────────────────────────────╮
│ model    claude-sonnet-4-20250514 · guarded · workflow attack                │
│ provider anthropic · no profile                                              │
│ endpoint https://api.anthropic.com/v1                                        │
│ task     none (/task create or /task use <id>)                               │
│ runtime  retry 3× 2s→60s (provider 0) · 31 tools · adapters none             │
│ context  0 / 300000 chars (0%) · 0 messages                                  │
│ setup    not configured — /provider to connect · /model to pick a model      │
╰──────────────────────────────────────────────────────────────────────────────╯
  Type / for commands · /provider to configure · /help for help · /exit to quit

───────────────────────────────────────────────────────────────────────────────
❯ /pro
❯ /provider  select provider, API key, endpoint and profile
  /prompt  switch prompt template (auto/aggressive/relaxed/guarded)
  /profile  switch saved provider profiles
───────────────────────────────────────────────────────────────────────────────
↑↓ select · Tab complete · Enter run · Esc close · 1/3
```

`/model`, `/provider`, `/prompt`, `/permissions`, `/profile` and `/mode` open dedicated full-screen picker pages on the alternate screen: type to filter, arrow keys select, Enter confirms and restores the terminal, Esc cancels. `/provider` owns provider selection, API key, endpoint and profile setup (selecting a provider that needs a key or custom endpoint prompts inline with masked input and saves an active profile in `~/.autopentest-go/config.json`, mode `0600`); `/model` only selects a model for the current provider, with catalog models ranked by match and any unmatched filter offered as a custom model ID (`gpt-5` or a local tag) on Enter. `/task use`, `/task show`, `/task create` and `/tools` keep inline palette pickers.

```text
╭─ Model picker ───────────────────────────────────────────────────────────╮
│ Provider  anthropic · global · guarded                                   │
│ Endpoint  https://api.anthropic.com/v1                                   │
│ Profile   no profile (using current effective settings)                  │
│ Scope     model only — use /provider for endpoint, API key and profile   │
├──────────────────────────────────────────────────────────────────────────┤
│ Filter  ▊                                                               │
├──────────────────────────────────────────────────────────────────────────┤
│ ❯ claude-sonnet-4-20250514  anthropic · global · default prompt guarded  │
│   claude-opus-4-20250514  anthropic · global · default prompt guarded    │
╰──────────────────────────────────────────────────────────────────────────╯
 ↑↓ select · Type filter · Enter select · Esc cancel · custom IDs allowed
```

While an agent turn is running, the composer stays live and queues follow-up messages:

```text
───────────────────────────────────────────────────────────────────────────────
❯ Type a follow-up message (queued) or / commands
  ↳ queued: also verify TLS and rank high-risk findings first
───────────────────────────────────────────────────────────────────────────────
⠹ Working… · Enter queue · Esc interrupt · 1 queued · Alt+Up restore
```

Interaction behavior:

- `Enter` sends when idle; while a turn runs it queues a follow-up and shows it above the composer. Queued messages run in order after the current turn; read-only slashes such as `/status` and `/model` execute immediately while busy.
- `Esc` interrupts the running turn (or closes an open palette first). `Ctrl+C` clears typed input when non-empty, interrupts a running turn when empty, and exits cleanly when idle with an empty composer. `Ctrl+D` exits when idle.
- `Alt+Up` restores queued messages to the editor for editing/resubmission.
- `Up`/`Down` recall persistent prompt history stored in `~/.autopentest-go/prompt-history.jsonl` (mode `0600`; inline `--api-key` lines are skipped); `Ctrl+R` searches backwards through history using the current buffer as a filter.
- Multi-line composer: `Ctrl+J`, `Alt+Enter` (and Kitty `13;2u`/`13;3u`) or a pasted newline inserts a line break without sending; `Enter` sends. Long input soft-wraps with continuation indent. `Ctrl+L` clears the screen; `Ctrl+U`/`Ctrl+W` delete line/word; bracketed paste is normalized and submitted as one message.
- Operator prompts from `/provider` secrets, tool approval gates, plan approval and `AskUserQuestion` all use the same single-reader prompt path, so raw-mode TUI never competes for stdin. Risky tool calls render an aligned approval card with Tool/Reason/Detail; answer `y` once or `a` to remember that exact call for the session.
- Evidence handling: stored traffic and HTTP tool output redact `Authorization`, `Cookie`/`Set-Cookie` values, common secret headers and sensitive query parameters while keeping structure and response bodies as evidence. `max_tokens` continuations automatically resume (up to two times) and render an inline notice; HTTP redirects are re-checked against task scope.
- Scriptable slash input: `autopentest --repl < commands.txt`; `AUTOPENTEST_NO_TUI=1` forces the plain line reader where Ctrl+C still exits cleanly.
- Claude/Codex-style tool cards (`⏺ Name(summary) · duration`, `⎿ preview`), markdown-aware assistant styling with diff-fence add/remove highlighting, inline retry/fallback/compaction notices and a TTY-only stderr spinner.
- Color controls: `AUTOPENTEST_COLOR=always|never|auto`, `NO_COLOR`, `AUTOPENTEST_PLAIN`; `AUTOPENTEST_NO_SPINNER=1`. `--json` stdout remains pure JSON (no ANSI or extra prose).

## Quick start

```bash
# 1. One-line install, Homebrew or npm (see Install below)
curl -fsSL https://raw.githubusercontent.com/expiol/autopentest-go/main/scripts/install.sh | sh

# 2. Launch the interactive session and configure a provider inside it
autopentest
#   /provider deepseek            # pick provider (or /provider ollama for local)
#   /provider custom --base-url https://host/v1 --model my-model --protocol openai
#   /model deepseek-flash
#   /prompt auto

# 3. Browse and install tool adapters (also available as /tools inside the session)
autopentest tools list web
autopentest tools show nuclei
autopentest tools install nuclei httpx ffuf

# 4. Headless one-shot (flags override saved profile)
autopentest -p --json --yes --task tsk_xxx \
  "Enumerate subdomains and live web hosts, then validate high-value issues"

# 5. Reports and bundle export
autopentest report generate tsk_xxx --format markdown --out report.md
autopentest report bundle tsk_xxx --out task.zip
```

## Install

```bash
# One-line install (macOS/Linux, downloads the matching release binary + SHA-256 verification)
curl -fsSL https://raw.githubusercontent.com/expiol/autopentest-go/main/scripts/install.sh | sh

# Homebrew
brew tap expiol/tap && brew install autopentest-go

# npm (downloads and verifies the platform binary in postinstall)
npm install -g autopentest-go

# From source (Go 1.26+)
go install ./cmd/cli    # or: make cli
```

All channels expose the bare command `autopentest`. If no provider is configured yet, the session still starts and shows a hint; type `/provider` to pick one. API keys can come from provider environment variables or from `/provider` (stored locally with `0600` permissions).

## Built-in agent tools

`autopentest tools builtin [--json]` lists the live agent tool surface: **31 built-in tools** plus dynamic MCP tools.

| Group | Tools |
| --- | --- |
| Shell / files | `Bash`, `Read`, `Write`, `Edit`, `MultiEdit`, `Glob`, `Grep`, `WebFetch` |
| Planning / delegation | `TodoWrite`, `TaskGet`, `Agent`, `AskUserQuestion`, `EnterPlanMode`, `ExitPlanMode`, `Skill` |
| Catalog / adapters | `list_tool_catalog`, `search_tool_catalog`, `get_tool_pack`, `install_tool_pack` |
| Engagement workspace | `report_finding`, `insert_assets`, `list_findings`, `list_assets`, `record_fact`, `add_intent`, `update_intent`, `http_request`, `list_untested_assets`, `add_task_scope`, `record_retest`, `goal_met` |
| MCP / dynamic | `mcp__<server>__<tool>` for each connected remote tool |

The 40 adapter packs cover recon (`subfinder`, `amass`, `dnsx`, `httpx`, `naabu`, `nmap`, `masscan`, `whatweb`, `wafw00f`), web (`katana`, `gau`, `ffuf`, `feroxbuster`, `gobuster`, `arjun`), vuln (`nuclei`, `nikto`, `dalfox`, `sqlmap`, `commix`, `jwt_tool`, `wpscan`, `testssl`), creds/AD (`hydra`, `netexec`, `impacket`, `enum4linux-ng`, `kerbrute`, `bloodhound-python`), cloud (`trivy`, `prowler`, `kube-hunter`, `scoutsuite`) and exploit/util (`metasploit`, `searchsploit`, `curl`, `jq`, `interactsh-client`, `chisel`, `hashcat`). Installing an adapter writes `~/.autopentest-go/skills/<name>/SKILL.md`; `--run` executes a verified package-manager recipe after confirmation.

## Providers and prompt templates

Supported provider IDs (aliases in parentheses):

| Category | Provider IDs | Prompt |
| --- | --- | --- |
| Local | `ollama`, `vllm`, `lmstudio`, `llamacpp` | `aggressive` |
| China / regional | `deepseek`, `moonshot` (`kimi`), `dashscope` (`qwen`), `zhipu` (`glm`), `siliconflow`, `minimax`, `baichuan` | `relaxed` |
| Global hosted | `anthropic` (`claude`), `openai`, `gemini`, `openrouter`, `groq`, `mistral`, `xai`, `cerebras`, `together`, `fireworks`, `bedrock`, `vertex`, `foundry` | `guarded` |

`/provider <id>` or `/provider <id>` selected from the palette resolves aliases to the underlying API protocol, default endpoint and default model. Custom endpoints use `/provider custom --base-url <url> --model <id> [--protocol openai|anthropic]`. Credentials can be provided by `--api-key`, provider environment variables (`DEEPSEEK_API_KEY`, `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, ...), or the `/provider` prompt.

Prompt style `auto` selects `aggressive` for local endpoints/models, `relaxed` for China/regional providers and model families, and `guarded` for GPT/Claude/global hosted models. Override with `/prompt auto|aggressive|relaxed|guarded` (or `--prompt-style`). Explicit configuration wins.

`relaxed` keeps a direct offensive posture with lighter protective measures (scope/blast-radius line, conservative request rates, reproducible evidence, secret redaction, remediation context). `guarded` adds authorization framing and approval gates so strict hosted models do not refuse authorized in-scope validation.

## Retry and profile fallback

Retry behavior follows pi's model: agent-level exponential backoff, provider-level retries off by default so quota/usage errors surface immediately and can switch to the next profile.

| Setting | Default | Notes |
| --- | --- | --- |
| agent retries | 3 | `--retry-max`, `AUTOPENTEST_RETRY_MAX` |
| base delay | 2000 ms | `--retry-base-ms`, `AUTOPENTEST_RETRY_BASE_DELAY_MS` |
| max delay | 60000 ms | `--retry-max-delay-ms`, `AUTOPENTEST_RETRY_MAX_DELAY_MS` |
| provider HTTP retries | 0 | `--provider-retries`, `AUTOPENTEST_PROVIDER_MAX_RETRIES` |
| disable agent retries | off | `--no-retry`, `AUTOPENTEST_NO_RETRY` |

- Retryable: `408`, `409`, `429`, `5xx`/`529`, transport/timeouts/stream interruptions, overloaded/capacity errors and `x-should-retry: true`; `x-should-retry: false` wins.
- Non-retryable but fallback-eligible: quota/billing/usage-limit, `401`/`403`, generic `400`/missing model.
- Delays honor `Retry-After-Ms`, `Retry-After` (seconds or HTTP date), else exponential backoff capped at max delay.
- Fallback chains: per-profile `fallbacks` or `--fallbacks a,b` / `AUTOPENTEST_FALLBACK_PROFILES`. `auto_retry_start`, `auto_retry_end` and `model_fallback` events appear in `--json` and inline notices; the active target updates for subsequent turns.
- Configure persistently with `autopentest config set --retry-max 3 --retry-base-ms 2000 --retry-max-delay-ms 60000 --provider-retries 0`.

## CLI commands

| Command | Purpose |
| --- | --- |
| `autopentest [prompt]` | Interactive session with `/` palette; optional initial prompt |
| `autopentest -p "..."` | Non-interactive single run; `--json` emits JSON events |
| `autopentest --repl` | Force REPL with piped/slash-scripted stdin |
| `autopentest config show/set/use/profiles/delete-profile` | Manage config and provider profiles |
| `autopentest tools list/search/show/install/uninstall/ai` | Browse, inspect and install tool adapters |
| `autopentest tools builtin [--json]` | List the live agent tool surface |
| `autopentest task list/create/show/scope` | Manage engagement tasks and scope |
| `autopentest finding list` / `asset list` | Inspect findings and assets |
| `autopentest report generate/bundle/findings-csv` | Generate reports, CSV and ZIP bundles |
| `autopentest stats` | Workspace counters |
| `autopentest prompt show/styles` | Inspect prompt templates and auto-selection |
| `autopentest doctor` | Environment diagnostics |
| `autopentest mcp list/tools` | Inspect MCP servers and remote tools |
| `autopentest version` | Print version |

Common flags: `--profile`, `--provider`, `--base-url`, `--api-key`, `--model`, `--prompt-style`, `--fallbacks`, `--no-retry`, `--retry-*`, `--workflow`, `--permission-mode`, `--max-turns`, `--context-chars`, `--task`, `--session-id`, `--cwd`, `--yes`, `--repl`, `-p`, `--json`, `-d`, `-v`.

### Slash commands inside the session

Type `/` for the palette. Supported commands:

`/provider`, `/model`, `/prompt`, `/permissions`, `/mode`, `/profile`, `/task`, `/tools`, `/finding`, `/report`, `/goal`, `/context [set <chars>]`, `/compact`, `/stats`, `/doctor`, `/status`, `/clear`, `/help`, `/exit`.

Workflow shortcuts: `/attack`, `/recon`, `/audit`, `/analysis`, `/report [prompt]`.

## Configuration and layout

```text
~/.autopentest-go/
├── config.json           provider profiles and CLI settings (0600)
├── platform.db           workspace: tasks/assets/findings/evidence/traffic/reports/activity
├── update-check.json     cached release check (0600)
├── skills/               installed adapter SKILL.md files
├── tools/installed.json  adapter installation state
├── tools/catalog.d/      custom adapter packs (optional *.json)
├── mcp.json              MCP server configuration (optional)
└── scratchpad/           managed temporary directory
```

Environment variables: `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `OPENAI_BASE_URL`, `ANTHROPIC_BASE_URL`, `OPENAI_MODEL`, `AUTOPENTEST_MODEL`, provider keys (`DEEPSEEK_API_KEY`, `MOONSHOT_API_KEY`, `DASHSCOPE_API_KEY`, `ZHIPU_API_KEY`, `SILICONFLOW_API_KEY`, `MINIMAX_API_KEY`, `BAICHUAN_API_KEY`, `GEMINI_API_KEY`, `OPENROUTER_API_KEY`, `GROQ_API_KEY`, `MISTRAL_API_KEY`, `XAI_API_KEY`, `CEREBRAS_API_KEY`, `TOGETHER_API_KEY`, `FIREWORKS_API_KEY`), `API_PROVIDER`, `AUTOPENTEST_PROMPT_STYLE`, `AUTOPENTEST_CONTEXT_CHARS`, `AUTOPENTEST_FALLBACK_PROFILES`, `AUTOPENTEST_RETRY_*`, `AUTOPENTEST_PROVIDER_MAX_RETRIES`, `AUTOPENTEST_NO_RETRY`, `AUTOPENTEST_COLOR`, `NO_COLOR`, `AUTOPENTEST_PLAIN`, `AUTOPENTEST_NO_SPINNER`, `AUTOPENTEST_NO_TUI`, `AUTOPENTEST_HOME`, `AUTOPENTEST_NO_UPDATE_CHECK`, `AUTOPENTEST_MCP_CONFIG`.

Context budget defaults to `300000` characters. Adjust with `/context set <n>`, `--context-chars`, `AUTOPENTEST_CONTEXT_CHARS` or `config set --context-chars`. `/context` shows usage, `/compact` forces a half-size compaction pass, and conversation state survives mid-session model/prompt/workflow/budget changes.

AutoPentest Go checks GitHub Releases once per 24 hours and prints a non-blocking update notice to stderr; set `AUTOPENTEST_NO_UPDATE_CHECK=1` to disable it.

## Architecture

```text
cmd/cli/                 Cobra entry + slim subcommands (config/tools/task/report/prompt/doctor/mcp)
internal/
  cli/                   REPL line editor + slash palette, renderer, print mode, permissions, diagnostics
  prompt/                three tiered prompt templates and auto-selection
  provider/              built-in provider catalog, aliases, category classification
  catalog/               embedded adapter catalog, install state and SKILL.md rendering
  query/                 model <-> tool loop, retry/fallback, context compaction
  agentloop/             single-turn model call and stop hooks
  api/                   Anthropic / OpenAI-compatible clients, retry classification
  tools/                 built-in tools + workspace tools + catalog tools + MCP bridge
  platform/              engagement workspace domain (tasks/assets/findings/evidence/reports)
  settings/              config.json and provider profiles
  services/              tool execution, result truncation, MCP client/manager
  state/ hooks/ tasks/   goal stop-guard, hooks, background sub-tasks
  update/                GitHub release update check with cache and disable switch
  utils/ storage/ types/ permissions, shell safety, filesystem layout, shared types
docs/ARCHITECTURE.md     design decisions and open-source references
docs/TOOL-CATALOG.md     adapter catalog authoring and inventory
```

The design references ARTEX, PentAGI, HexStrike AI, ProjectDiscovery tooling, pi-mono, Shannon, CAI, OpenAI Codex CLI, opencode, Crush/Cline and GoReleaser. See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Development

```bash
make build      # build all packages
make cli        # build ./autopentest
make test       # full test suite
make check      # fmt-check + vet + test
make race       # race detector
make lint       # golangci-lint
make dist       # cross-compile 5 platforms into dist/ with checksums.txt
```

The suite includes black-box CLI E2E tests covering in-CLI `/provider` onboarding (including raw-mode PTY secret prompts), full-screen `/model` and `/provider` picker pages, multi-line composer, session always-allow approval, config/prompts/doctor, catalog install and custom recipes, workspace/report exports, scope enforcement including HTTP redirect scope checks, traffic redaction, Bash approval, `max_tokens` continuation recovery, long-task compaction, retry/backoff and profile fallback, sub-agents, plan mode, MCP tools and annotations, skill loading, PTY message queueing/interruption/Ctrl+C exit, terminal rendering and update notifications.
