# PwnTerm

**The red-team agent for your terminal. Local SQLite attack graph, multi-role auth replay, scanner output distillers, and fail-closed proxy pinning — in one static Go binary.**

[pwnterm.sh](https://pwnterm.sh) · [English](README.md) · [简体中文](README.zh-CN.md)

[![Website](https://img.shields.io/badge/website-pwnterm.sh-3a49a2?style=flat-square)](https://pwnterm.sh)
[![Release](https://img.shields.io/github/v/release/expiol/pwnterm?style=flat-square)](https://github.com/expiol/pwnterm/releases/latest)
[![npm](https://img.shields.io/npm/v/pwnterm?style=flat-square)](https://www.npmjs.com/package/pwnterm)
[![Go](https://img.shields.io/badge/Go-1.26%2B-00ADD8?style=flat-square&logo=go)](https://go.dev/)

![PwnTerm interactive CLI demo](docs/assets/pwnterm-demo.gif)

## Install & Run

```bash
# macOS / Linux
curl -fsSL https://pwnterm.sh/install.sh | sh

# Start
pwnterm
```

Also available via Homebrew (`brew tap expiol/tap && brew install pwnterm`), npm (`npm install -g pwnterm`), or Go (`go install github.com/expiol/pwnterm/cmd/pwnterm@latest`).

On first launch, PwnTerm opens the model picker — connect DeepSeek, Claude, OpenAI, Gemini, local Ollama/vLLM, or any custom gateway, then work in plain language.

## Highlights

- **Attack-Graph Memory** — assets, credentials, hypotheses, traffic, and findings persist in local SQLite (`~/.pwnterm/platform.db`) and survive context compaction.
- **Multi-Role Auth Replay** — replay a request across `admin`, `user_b`, and `unauth` in one call (`traffic_replay_matrix`) to verify BOLA/IDOR via status, byte, and JSON diffs.
- **Scanner Distillers** — `subfinder`, `httpx`, `naabu`, and `nuclei` outputs are parsed into structured graph entities while bulky raw output is archived out of context.
- **Fail-Closed Proxy Pinning** — lock all tools, subprocesses, interactive sessions, and MCP servers (plus optional LLM API traffic) to a `socks5` / `socks5h` / `http` / `https` tunnel with remote DNS. If the tunnel drops, active sockets sever, subprocesses stop, scratch files wipe, and direct egress stays locked.
- **Plain-Language Control & Terminal UX** — configure targets, proxy tunnels, rate limits, tool installs, interactive sessions, and Markdown/HTML/ZIP reports directly in chat. Drag anywhere in the terminal to copy; `Cmd`/`Ctrl`+Click (`Ctrl+O`) opens URLs and reports; press `Enter` mid-turn to queue follow-ups.
- **20+ Models & Opt-In `/remote`** — zero listening ports and zero telemetry by default. Run `/remote` only when you want a local browser view or a TLS 1.3 QR code to monitor and approve actions from your phone.

## Optional Shortcuts

Everything works via natural language; type `/` anytime if you prefer visual pickers:

- `/model` — switch providers, API keys, or custom OpenAI/Anthropic gateways (auto-discovers `/models`)
- `/proxy` — pin, inspect, reconnect, or clear an outbound SOCKS5/HTTP proxy and toggle LLM routing
- `/remote` — open a local dashboard or pair your phone over TLS 1.3 QR
- `/board` / `/report` — view the live attack-graph board or export reports

For CI or one-shot scripts: `pwnterm -p "Check exposed endpoints and headers on https://staging.example.com"` (or `--proxy socks5h://127.0.0.1:1080`).

## Development

```bash
make check   # gofmt + go vet + tests
make race    # race detector
make lint    # golangci-lint
```

*For authorized security testing only.*
