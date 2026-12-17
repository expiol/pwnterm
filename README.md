# PwnTerm

**A security-native CLI red-team harness. Type `pwnterm` and start working — target scope is enforced at the network layer, engagement state lives in a local SQLite attack graph, and noisy scanner output is distilled automatically.**

[Website (pwnterm.sh)](https://pwnterm.sh) · [English](README.md) · [简体中文](README.zh-CN.md)

[![Website](https://img.shields.io/badge/website-pwnterm.sh-0ea5e9?style=flat-square)](https://pwnterm.sh)
[![Release](https://img.shields.io/github/v/release/expiol/pwnterm?style=flat-square)](https://github.com/expiol/pwnterm/releases/latest)
[![Go](https://img.shields.io/badge/Go-1.26%2B-00ADD8?style=flat-square&logo=go)](https://go.dev/)
[![Interface](https://img.shields.io/badge/interface-CLI--first-1e1e2e?style=flat-square)](#)
[![MCP](https://img.shields.io/badge/MCP-supported-6c5ce7?style=flat-square)](#)

> [!WARNING]
> PwnTerm runs real commands and security tools against real targets. Only test systems you are explicitly authorized to assess, and bind the authorized scope to your task.

![PwnTerm interactive CLI demo](docs/assets/pwnterm-demo.gif)

## Quick Start

Install once, then just run `pwnterm` — no flags or subcommands required:

```bash
# Install (macOS / Linux)
curl -fsSL https://pwnterm.sh/install.sh | sh
# (or from GitHub directly: curl -fsSL https://raw.githubusercontent.com/expiol/pwnterm/main/scripts/install.sh | sh)

# Start
pwnterm
```

Also available via Homebrew (`brew tap expiol/tap && brew install pwnterm`), npm (`npm install -g pwnterm`), or Go (`go install github.com/expiol/pwnterm/cmd/pwnterm@latest`).

### What happens when you run `pwnterm`

1. **First run**: Automatically opens the **Connect a Model** picker — choose DeepSeek, Claude, GPT, local Ollama, or a custom endpoint, paste your API key (masked, saved locally to `~/.pwnterm/config.json` with `0600` permissions), and you are straight in the prompt.
2. **Everyday use**: Just talk in plain language — describe your target and off-limits paths (e.g. *"Assess `api.acme.com` for auth & BOLA flaws, stay out of `/admin` and `/logout`"*), and PwnTerm automatically spins up the engagement graph, locks the network-layer Egress Scope Proxy, installs needed adapters, and writes reports. Drag with your mouse anywhere in the terminal to highlight and copy automatically (OSC 52 SSH-ready), or Cmd/Ctrl+Click (`Ctrl+O`) any URL or report to open it.
3. **Optional `/` picker shortcuts**:
   - `/model` — switch models, providers, API keys, or add multiple custom OpenAI/Anthropic gateways (auto-fetches remote `/models`)
   - `/remote` — *(optional, alias `/web`)* zero-flag control panel: open a local dashboard in your browser with automatic login, or display a TLS 1.3 terminal QR code to pair your phone when stepping away
   - `/board` — inspect the live Attack-Graph Situation Board and Egress Scope Proxy stats
   - `/task` / `/tools` / `/report` — visual pickers to switch saved engagements, browse the 40 tool adapters, or export Markdown/HTML reports (all also handled automatically via chat)

While a turn is running, the composer stays live: press `Enter` to queue follow-up instructions, `Alt+Up` to edit queued messages, or `Esc` / `Ctrl+C` to interrupt.

## Why a Security-Native Harness

- **Network-Layer Egress Scope Proxy** — every `http_request`, `Bash` subprocess (`curl`, `nuclei`, `ffuf`, Python scripts), persistent interactive session, and `stdio` MCP tool automatically routes through an in-process HTTP / HTTPS `CONNECT` / `SOCKS5` gateway. Out-of-scope hosts, `!exclude` paths (such as `!*/logout*`), DNS-rebinding / cloud-metadata (`169.254.169.254`) pivots, and WAF `403/429` storms are blocked at the socket layer, while in-scope traffic is automatically redacted and recorded.
- **SQLite Attack-Graph World State** — targets, assets, identities, hypotheses, findings, redacted HTTP traffic, and cold artifacts persist in `~/.pwnterm/platform.db` instead of disappearing when long conversations compact.
- **Context-Aware Dynamic Tool Surface** — 39 non-overlapping built-in tools (`configure_engagement`, `upsert_identity` + `traffic_replay_matrix`, `session_open` / `session_exec`, `propose_hypothesis`, `tool_catalog`, …) mounted dynamically per task & workflow (`16–27` tools in unbound/audit/report modes, full `39` in active engagements) to save tokens and sharpen tool selection.
- **Deterministic Output Distillers** — high-noise scanner outputs (`httpx`, `subfinder`, `naabu`, `nuclei`) are parsed into structured graph entities while >8 KB raw outputs are archived as cold artifacts (`read_artifact_slice`), keeping model context sharp across 300k-char engagements.
- **Auto-Selected Prompt Postures & Failover** — automatically selects `aggressive` (local Ollama/vLLM), `relaxed` (DeepSeek/Kimi/Qwen/GLM), or `guarded` (Claude/GPT/Gemini) prompts, with exponential backoff and profile fallback.
- **Opt-In Encrypted Remote Companion** — pure CLI with zero open ports by default. When needed, `/remote` launches a local auto-authenticated browser view or renders a TLS 1.3 QR code (`HttpOnly` cookies, brute-force lockouts, CIDR/Origin guards) for mobile monitoring.

## Headless & Scripting (Optional)

For CI pipelines or one-shot scripts, pass `-p`:

```bash
pwnterm -p -y -m deepseek/deepseek-flash "Verify security headers and exposed endpoints on https://staging.example.com"
```

Architecture details: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) · Adapter catalog: [docs/TOOL-CATALOG.md](docs/TOOL-CATALOG.md)

## Development

```bash
make check   # gofmt + go vet + full test suite
make race    # race detector
make lint    # golangci-lint
```
