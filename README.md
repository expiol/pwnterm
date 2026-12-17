# AutoPentest Go

**A security-native CLI red-team harness. Type `autopentest` and start working — target scope is enforced at the network layer, engagement state lives in a local SQLite attack graph, and noisy scanner output is distilled automatically.**

[English](README.md) · [简体中文](README.zh-CN.md)

[![Release](https://img.shields.io/github/v/release/expiol/autopentest-go?style=flat-square)](https://github.com/expiol/autopentest-go/releases/latest)
[![Go](https://img.shields.io/badge/Go-1.26%2B-00ADD8?style=flat-square&logo=go)](https://go.dev/)
[![Interface](https://img.shields.io/badge/interface-CLI--first-1e1e2e?style=flat-square)](#)
[![MCP](https://img.shields.io/badge/MCP-supported-6c5ce7?style=flat-square)](#)

> [!WARNING]
> AutoPentest Go runs real commands and security tools against real targets. Only test systems you are explicitly authorized to assess, and bind the authorized scope to your task.

![AutoPentest Go interactive CLI demo](docs/assets/autopentest-demo.gif)

## Quick Start

Install once, then just run `autopentest` — no flags or subcommands required:

```bash
# Install (macOS / Linux)
curl -fsSL https://raw.githubusercontent.com/expiol/autopentest-go/main/scripts/install.sh | sh

# Start
autopentest
```

Also available via Homebrew (`brew tap expiol/tap && brew install autopentest-go`), npm (`npm install -g autopentest-go`), or Go (`go install ./cmd/cli`).

### What happens when you run `autopentest`

1. **First run**: Automatically opens the **Connect a Model** picker — choose DeepSeek, Claude, GPT, local Ollama, or a custom endpoint, paste your API key (masked, saved locally to `~/.autopentest-go/config.json` with `0600` permissions), and you are straight in the prompt.
2. **Everyday use**: Just chat naturally to run assessments, or type `/` to open the inline command palette without ever leaving the terminal session:
   - `/model` — switch models, providers, API keys, or saved profiles in one unified picker
   - `/task` — create or switch an engagement task and bind authorized scope (e.g. `scope=api.example.com,!*/logout*`)
   - `/board` — inspect the live Attack-Graph Situation Board and Egress Scope Proxy stats
   - `/tools` — install any of the 40 built-in red-team tool adapters (or simply ask the agent in chat)
   - `/report` — generate a Markdown or HTML penetration test report
   - `/web` — *(optional)* attach a TLS 1.3 encrypted remote Web viewer (`/web start 0.0.0.0:8787 --tls`) when stepping away from your machine, and `/web stop` to close it anytime

While a turn is running, the composer stays live: press `Enter` to queue follow-up instructions, `Alt+Up` to edit queued messages, or `Esc` / `Ctrl+C` to interrupt.

## Why a Security-Native Harness

- **Network-Layer Egress Scope Proxy** — every `http_request`, `Bash` subprocess (`curl`, `nuclei`, `ffuf`, Python scripts), persistent interactive session, and `stdio` MCP tool automatically routes through an in-process HTTP / HTTPS `CONNECT` / `SOCKS5` gateway. Out-of-scope hosts, `!exclude` paths (such as `!*/logout*`), DNS-rebinding / cloud-metadata (`169.254.169.254`) pivots, and WAF `403/429` storms are blocked at the socket layer, while in-scope traffic is automatically redacted and recorded.
- **SQLite Attack-Graph World State** — targets, assets, identities, hypotheses, findings, redacted HTTP traffic, and cold artifacts persist in `~/.autopentest-go/platform.db` instead of disappearing when long conversations compact.
- **Multi-Identity HTTP Workbench & Persistent Sessions** — 43 built-in agent tools including `upsert_identity` + `traffic_replay_matrix` (one-step BOLA/IDOR matrix testing across roles) and `session_open` / `session_exec` (stateful interactive shells & tunnels).
- **Deterministic Output Distillers** — high-noise scanner outputs (`httpx`, `subfinder`, `naabu`, `nuclei`) are parsed into structured graph entities while >8 KB raw outputs are archived as cold artifacts (`read_artifact_slice`), keeping model context sharp across 300k-char engagements.
- **Auto-Selected Prompt Postures & Failover** — automatically selects `aggressive` (local Ollama/vLLM), `relaxed` (DeepSeek/Kimi/Qwen/GLM), or `guarded` (Claude/GPT/Gemini) prompts, with exponential backoff and profile fallback.
- **Opt-In Encrypted Remote Viewer** — pure CLI with zero open ports by default. When needed, `/web start <addr> --tls` enforces TLS 1.3, `HttpOnly` session cookies, brute-force lockouts, and CIDR/Origin guards.

## Headless & Scripting (Optional)

For CI pipelines or one-shot scripts, pass `-p`:

```bash
autopentest -p -y -m deepseek/deepseek-flash "Verify security headers and exposed endpoints on https://staging.example.com"
```

Architecture details: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) · Adapter catalog: [docs/TOOL-CATALOG.md](docs/TOOL-CATALOG.md)

## Development

```bash
make check   # gofmt + go vet + full test suite
make race    # race detector
make lint    # golangci-lint
```
