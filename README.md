# AutoPentest Go

**A security-native CLI red-team harness that enforces target scope at the network layer, maintains a structured SQLite attack-graph world state, distills noisy security tool output, and optionally attaches an encrypted TLS 1.3 Web remote viewer.**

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

- **Claude Code / Codex-style terminal experience** — run bare `autopentest` (first run launches guided model setup automatically), type `/` for the inline command palette, use the unified `/model` full-screen picker to connect or switch providers, models, API keys and saved profiles in one step, queue follow-up messages while a turn runs, and interrupt with `Esc` / `Ctrl+C`.
- **Network-layer Egress Scope Proxy** — every `http_request`, `Bash` subprocess (`curl`, `nuclei`, `ffuf`, Python scripts), persistent interactive session and `stdio` MCP server automatically routes through an in-process HTTP / HTTPS `CONNECT` / `SOCKS5` gateway enforcing `ScopePolicy` (`!exclude` rules, post-DNS IP rebinding & cloud-metadata blocking, per-host token-bucket rate limits, WAF `403/429` storm cooldown, and automatic redacted traffic capture).
- **Attack-Graph World State (SQLite v8)** — engagement state lives in structured tables (`tasks`, `assets`, `identities`, `hypotheses`, `findings`, `traffic`, `artifacts`, `steering_inbox`) rather than fragile chat scrollback; inspect live progress anytime with `/board`.
- **Multi-Identity Replay & Persistent Sessions** — built-in `upsert_identity` and `traffic_replay_matrix` test BOLA/IDOR and privilege boundaries across multiple roles in one call; `session_open` / `session_exec` maintain stateful interactive shell/tunnel sessions.
- **Deterministic Output Distillers & 40 Tool Adapters** — automatically parses noisy scanner output (`httpx`, `subfinder`, `naabu`, `nuclei`) into structured assets/facts, archives >8 KB raw output into cold artifacts (`read_artifact_slice`), and ships 40 red-team adapter packs + 4 tactical Domain Packs.
- **Opt-in Encrypted Web Remote Viewer & Notifications** — pure CLI by default; attach an optional read/approve Web companion on demand via `/web start 0.0.0.0:8787 --tls` (or `autopentest daemon --tls-auto`) with TLS 1.3, `HttpOnly` session cookies, brute-force lockout, CIDR allowlists, and Telegram / signed Webhook approval alerts.
- **Provider-tiered prompts, retry & fallback** — `aggressive` (local), `relaxed` (DeepSeek/Kimi/Qwen/GLM) and `guarded` (Claude/GPT/Gemini) selected automatically, plus pi-style exponential backoff and profile fallback.

## Terminal experience

On first launch without credentials, `autopentest` opens a guided full-screen **Welcome — Connect a Model** picker (`Esc` skips anytime). Once connected, bare `autopentest` enters the session directly:

```text
╭─ AutoPentest Go v4.0.0 ──────────────────────────────────────────────────────╮
│ model    deepseek-flash · relaxed · workflow attack                          │
│ provider deepseek (openai) · deepseek                                        │
│ endpoint https://api.deepseek.com/v1                                         │
│ task     tsk_a9ecbdf9 — Verify BOLA/IDOR · scope 127.0.0.1, !*/logout*       │
│ runtime  retry 3× 2s→60s (provider 0) · 43 tools · adapters nuclei, httpx    │
│ context  0 / 300000 chars (0%) · 0 messages                                  │
╰──────────────────────────────────────────────────────────────────────────────╯
  Type / for commands · /model to switch model · /board for situation · /exit to quit
```

`/model`, `/prompt`, `/permissions` and `/mode` open dedicated full-screen picker pages on the alternate screen. `/model` unifies model switching, provider selection, API key setup (masked input saved to `~/.autopentest-go/config.json` with mode `0600`) and saved profiles in one place — picking `deepseek/deepseek-flash`, `deepseek/deepseek-v4-pro`, `anthropic/claude-sonnet-4-20250514`, `ollama/qwen2.5-coder` or `custom` switches provider and prompts for credentials only when not already saved.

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

# 2. Launch interactive TUI (first run opens guided model & API key setup automatically)
autopentest
#   /model                        # unified picker for models, providers, API keys & profiles
#   /model deepseek/deepseek-v4-pro
#   /task create "Assess API" scope=api.example.com,!*/logout*
#   /board                        # inspect live attack-graph situation board & egress stats
#   /web start 0.0.0.0:8787 --tls # optional: attach encrypted TLS 1.3 remote Web viewer

# 3. Browse and install tool adapters (also available as /tools inside the session)
autopentest tools list web
autopentest tools install nuclei httpx ffuf

# 4. Headless one-shot (-m accepts provider/model shorthand)
autopentest -p --json -y -m deepseek/deepseek-flash --task tsk_xxx \
  "Enumerate live endpoints, test multi-role access control and report findings"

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

`autopentest tools builtin [--json]` lists the live agent tool surface: **43 built-in tools** plus dynamic MCP tools.

| Group | Tools |
| --- | --- |
| Shell / files | `Bash`, `Read`, `Write`, `Edit`, `MultiEdit`, `Glob`, `Grep`, `WebFetch` |
| Persistent sessions | `session_open`, `session_exec`, `session_list`, `session_close` |
| Planning / delegation | `TodoWrite`, `TaskGet`, `Agent`, `AskUserQuestion`, `EnterPlanMode`, `ExitPlanMode`, `Skill` |
| Catalog / adapters | `list_tool_catalog`, `search_tool_catalog`, `get_tool_pack`, `install_tool_pack` |
| World Graph & findings | `report_finding`, `insert_assets`, `list_findings`, `list_assets`, `record_fact`, `add_intent`, `update_intent`, `list_untested_assets`, `add_task_scope`, `record_retest`, `goal_met` |
| Auth / HTTP workbench & hypotheses | `http_request`, `upsert_identity`, `list_identities`, `traffic_search`, `traffic_replay_matrix`, `propose_hypothesis`, `update_hypothesis`, `list_hypotheses`, `read_artifact_slice` |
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
| `autopentest daemon [--tls-auto]` | Run standalone encrypted Web remote viewer & Hypothesis DAG daemon |
| `autopentest notify test` | Send a test notification to Telegram / signed Webhook |
| `autopentest version` | Print version |

Common flags: `-m/--model` (`<model>` or `<provider>/<model>`), `--provider`, `--api-key`, `--base-url`, `-p/--print`, `--json`, `--task`, `--workflow`, `--max-turns`, `-y/--yes`, `--cwd`, `-v/--verbose`, `-d/--debug`.

### Slash commands inside the session

Type `/` for the palette. Supported commands:

`/model`, `/prompt`, `/permissions`, `/mode`, `/task`, `/tools`, `/finding`, `/report`, `/goal`, `/board`, `/web`, `/context [set <chars>]`, `/compact`, `/stats`, `/doctor`, `/status`, `/clear`, `/help`, `/exit`.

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
