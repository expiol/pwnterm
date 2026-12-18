# PwnTerm

**The red-team agent for your terminal. Local SQLite attack graph, multi-role auth replay, scanner output distillers, and fail-closed proxy pinning — in one static Go binary.**

[pwnterm.sh](https://pwnterm.sh) · [English](README.md) · [简体中文](README.zh-CN.md)

[![Website](https://img.shields.io/badge/website-pwnterm.sh-3a49a2?style=flat-square)](https://pwnterm.sh)
[![Release](https://img.shields.io/github/v/release/expiol/pwnterm?style=flat-square)](https://github.com/expiol/pwnterm/releases/latest)
[![npm](https://img.shields.io/npm/v/pwnterm?style=flat-square)](https://www.npmjs.com/package/pwnterm)
[![Go](https://img.shields.io/badge/Go-1.26%2B-00ADD8?style=flat-square&logo=go)](https://go.dev/)
[![License](https://img.shields.io/badge/license-MIT-3a49a2?style=flat-square)](LICENSE)

![PwnTerm interactive CLI demo](docs/assets/pwnterm-demo-a74221d768c9.gif)

## Install & Run

```bash
# macOS / Linux
curl -fsSL https://pwnterm.sh/install.sh | sh

# Start
pwnterm
```

```powershell
# Windows (PowerShell)
irm https://pwnterm.sh/install.ps1 | iex

# Start
pwnterm
```

Also available via Homebrew (`brew tap expiol/tap && brew install pwnterm`), npm (`npm install -g pwnterm`), or Go (`go install github.com/expiol/pwnterm/cmd/pwnterm@latest`).

On first launch, PwnTerm opens the model picker — connect DeepSeek, Claude, OpenAI, Gemini, local Ollama/vLLM, or any custom gateway, then work in plain language.

## Highlights

- **Attack-Graph Memory** — assets, credentials, hypotheses, traffic, and findings persist in local SQLite (`~/.pwnterm/platform.db`) and survive context compaction with no artificial turn caps.
- **Token-Native Context Budgets** — Pi-style context accounting uses real provider prompt/completion usage as ground truth, model-family tokenizer profiles + per-model calibration, and configurable token windows such as `300k` or `1m` (`--context-window 1m`, `/context set 300k`, `contextWindow`), with `reserveTokens` / `keepRecentTokens` compaction and overflow recovery. Volatile runtime context (live situation board/playbooks) is attached at the request tail instead of the system prompt, keeping the cached system+tools+history prefix stable across turns. See [docs/TOKEN-ACCOUNTING.md](docs/TOKEN-ACCOUNTING.md).
- **Multi-Role Auth Replay** — replay a request across `admin`, `user_b`, and `unauth` in one call (`traffic_replay_matrix`) to verify BOLA/IDOR via status, byte, and JSON diffs.
- **Progressive Tool Loading** — a small core toolset stays resident; specialized workspace, session and MCP tools are discovered and activated on demand through `ToolSearch` (Claude Code-style). Stable tool ordering plus compact schemas cut prompt overhead while preserving the full security workbench.
- **Clean TUI & Cache-Hit Footer** — compact banner (model, context meter, scope, non-default flags only), short optional startup animation, and a live DeepSeek-Harness-style footer (`↑uncached ↓output · cache <hit-rate>%`); SIGWINCH resize, spinner-safe approval prompts, and complete `/help`. Disable animation with `PWNTERM_NO_ANIMATION=1`.
- **Claude Code-style interrupt & background tasks** — while a foreground Bash command or sub-agent runs, a contextual `↳ Ctrl+B to run in background · Esc to interrupt` hint appears directly under the running operation; `Esc` interrupts a running turn and terminates the command process group; `Ctrl+B` moves the running foreground Bash command or sub-agent to the background in place (no restart). The model itself can start background work with `run_in_background` for dev servers/watchers/fuzzers, long scans/builds/tests or parallelizable tasks (default 30 min, max 2 h, `timeout=0` for servers that must stay up), and waits efficiently with `TaskGet(wait_ms)` instead of polling; `TaskGet`/`TaskList`/`TaskKill` and `/jobs` cover inspection and stopping. Start/completion notices and a Grok-style `◎ N background task still running · /jobs` idle cue keep the operator informed, while prompt/tool/help guidance teaches the model when to background, when not to, and never to append shell `&` or busy-poll.
- **Fail-closed security defaults** — the default permission mode only auto-allows read-only/scoped workbench tools and benign shell commands; writes, WebFetch, mutating MCP tools, scope/proxy/permission changes and unknown tools require approval. Bash/session tools block egress-proxy bypasses, raw-socket tools ask first, WebFetch is scope-bound through the Egress Scope Gateway, `scope: ["*"]` never authorizes loopback/RFC1918/cloud-metadata IPs, the remote control plane enforces Origin+JSON+prompt-ownership checks with generated loopback tokens, the fallback console has nonce-based CSP and no inline handlers, and the Web bundle refuses unverified downloads.
- **Scanner Distillers** — `subfinder`, `httpx`, `naabu`, and `nuclei` outputs become structured graph assets while bulky raw output is archived out of context.
- **Fail-Closed Proxy Pinning** — lock all tools, subprocesses, interactive sessions, and MCP servers (plus optional LLM API traffic) to a `socks5` / `socks5h` / `http` / `https` tunnel with remote DNS. If the tunnel drops, active sockets sever, subprocesses stop, scratch files wipe, and direct egress stays locked.
- **Opt-In `/remote` Board, Asset Map & Evidence Vault** — zero listening ports and zero frontend bloat in normal CLI mode. When you run `/remote`, PwnTerm lazily fetches and SHA-256 verifies its Web workspace (`~/.pwnterm/web/`): track sequential `PWN-1`, `PWN-2` issues and sub-tasks across a 7-column board with automatic milestone reports, inspect live **Assets & Attack Surface**, audit **Findings & Raw HTTP Request/Response Evidence Chains**, and steer or approve (`[y/N/a]`) the live CLI remotely. A dismissible, non-blocking update chip reports newer releases; `/remote` never forces or performs an update.
- **Self-Hosted Cloud Hub (`pwnterm hub`)** — run your own TLS 1.3 control plane on any VPS (or tell PwnTerm your SSH host in plain language to auto-deploy it). Cloud deploy keeps the master token server-side, mints a pre-bound revocable `pwn_rt_...` runtime token for this CLI, and connects outbound over encrypted reverse WebSockets with cert fingerprint pinning — no inbound ports on your operator machine and no admin token in URLs or local config.
- **Evidence-grade exports & DB maintenance** — `pwnterm report bundle` (or `/report zip`) writes a self-verifying evidence ZIP with findings/assets/evidence JSON, captured HTTP traffic, raw artifact blobs, a SHA-256 manifest and `sha256sums.txt`; `pwnterm backup` runs an integrity check and `VACUUM INTO` snapshot, and `pwnterm prune` applies retention safely. Traffic capture is bounded (with explicit truncation markers) while proxy forwarding streams full bodies.
- **Cloud provider protocols** — Anthropic Messages API on Amazon Bedrock (SigV4/bearer, body hash), Google Vertex AI (`rawPredict`/`streamRawPredict`, ADC/service-account JWT) and Azure AI Foundry (`/anthropic/v1/messages`) are supported with fail-closed configuration when credentials/project/resource are missing.

## Optional Shortcuts

Everything works via natural language; type `/` anytime if you prefer visual pickers:

- `/model` — switch providers, API keys, or custom OpenAI/Anthropic gateways (auto-discovers `/models`)
- `/proxy` — pin, inspect, reconnect, or clear an outbound SOCKS5/HTTP proxy and toggle LLM routing
- `/remote` — open the local Board & Evidence workspace, pair a phone over TLS 1.3 QR, or link/deploy a `pwnterm hub` cloud server
- `/board` / `/report` — view the live `PWN-N` situation board or export Markdown/HTML/ZIP evidence bundles (`/report zip` includes traffic + SHA-256 manifest)
- `pwnterm backup` / `pwnterm prune` — verify + snapshot the workspace DB, or prune old terminal tasks (dry-run by default)

For CI or one-shot scripts: `pwnterm -p "Check exposed endpoints and headers on https://staging.example.com"` (or `--proxy socks5h://127.0.0.1:1080`).
To run a standalone cloud control plane: `pwnterm hub --listen 0.0.0.0:8787 --admin-user admin --admin-pass "<strong-password>"`.

## Development

```bash
make check   # gofmt + go vet + tests
make eval    # deterministic mock-provider eval suite (no API key needed)
make race    # race detector
make lint    # golangci-lint
make web-ui  # build on-demand React Web workspace
```

Development environment, required checks, and pull-request flow are documented in [CONTRIBUTING.md](CONTRIBUTING.md).

Real-provider E2E evaluation (consumes API tokens; reads config through a temporary `PWNTERM_HOME` and never prints or persists keys):

```bash
python3 scripts/eval/run_e2e.py --binary ./pwnterm --scenarios all \
  --config ~/.pwnterm/config.json --out /tmp/pwnterm-eval.json
```

Use `--debug` or `PWNTERM_TRACE_FILE=/path/requests.jsonl` to emit a privacy-preserving request trace (tool count, schema/system sizes, prefix fingerprints, latency, cache-hit token metrics, reasoning tokens, model-aware prompt-token estimates and real prompt/context tokens — no prompts or credentials). `--debug` also writes redacted API query/success/error logs to `~/.pwnterm/logs/pwnterm.log` (override with `PWNTERM_LOG_FILE`); no prompts, API keys or Authorization headers are logged. DeepSeek and regional model pricing now populate `total_cost_usd`. Context accounting details are in [docs/TOKEN-ACCOUNTING.md](docs/TOKEN-ACCOUNTING.md).

## Security

PwnTerm is for authorized security testing only. Scope, permission, and egress controls are fail-closed by default, but they are operator-configured and are not a sandbox — review approval prompts and run untrusted engagements in a disposable environment.

- **Report a vulnerability privately:** use [GitHub private vulnerability reporting](https://github.com/expiol/pwnterm/security/advisories/new); please do not open public issues for security bugs. See [SECURITY.md](SECURITY.md) for supported versions, scope, safe harbor, and operator guidance.
- **Security model:** see the *Security and safety controls* section of [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## License

PwnTerm is released under the [MIT License](LICENSE).

## Contributing

Contributions are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md), [CHANGELOG.md](CHANGELOG.md), and the issue/PR templates.

*For authorized security testing only.*
