# PwnTerm

**The red-team agent for your terminal. Remembers the engagement, locks your proxy and scope, and backs every finding with proof.**

[pwnterm.sh](https://pwnterm.sh) · [English](README.md) · [简体中文](README.zh-CN.md)

[![Website](https://img.shields.io/badge/website-pwnterm.sh-3a49a2?style=flat-square)](https://pwnterm.sh)
[![Release](https://img.shields.io/github/v/release/expiol/pwnterm?style=flat-square)](https://github.com/expiol/pwnterm/releases/latest)
[![npm](https://img.shields.io/npm/v/pwnterm?style=flat-square)](https://www.npmjs.com/package/pwnterm)
[![Go](https://img.shields.io/badge/Go-1.26%2B-00ADD8?style=flat-square&logo=go)](https://go.dev/)
[![License](https://img.shields.io/badge/license-MIT-3a49a2?style=flat-square)](LICENSE)



## Plugin quick start (v3.5+)

```bash
# 1. list bundled demos (shipped inside the pwnterm binary; offline)
pwnterm plugin examples

# 2. one-command demo: verify -> install -> enable -> grant to task
pwnterm plugin demo c2-mock --task PWN-1

# 3. inspect / diagnose / remove
pwnterm plugin inspect c2-mock --task PWN-1
pwnterm plugin doctor c2-mock --task PWN-1
pwnterm plugin remove c2-mock

# 4. package your own plugin (operator key; no OpenSSL needed)
pwnterm plugin keygen --name demo
pwnterm plugin pack ./my-plugin --key demo
pwnterm plugin use ./my-plugin.pwnterm-plugin --task PWN-1 --pubkey ~/.pwnterm/plugin-keys/demo.pub
```

In the TUI use `/plugin examples`, `/plugin demo <id>`, `/plugin use <id>`, `/plugin doctor <id>`. Demo and bundle signatures are local/TOFU (`official=false`); third-party binaries still require a usable OS sandbox (macOS Seatbelt / Linux bubblewrap), and C2 execute/stop always requires launcher approval. No marketplace and no auto-upgrade.

## Install

```bash
# macOS / Linux
curl -fsSL https://pwnterm.sh/install.sh | sh
pwnterm
```

```powershell
# Windows (PowerShell)
irm https://pwnterm.sh/install.ps1 | iex
pwnterm
```

Also available via Homebrew (`brew tap expiol/tap && brew install pwnterm`), npm (`npm install -g pwnterm`), or Go (`go install github.com/expiol/pwnterm/cmd/pwnterm@latest`).

Pick a model on first launch (DeepSeek, Claude, OpenAI, Gemini, local Ollama/vLLM, or any custom gateway), then talk in plain language — setting proxies, defining scope, or adding remote machines all work through conversation.

## Features

- **Persistent attack memory** — discovered assets, credentials, tested hypotheses, and dead ends survive long runs and context compaction; interrupted runs resume cleanly.
- **Multi-role auth comparison** — replay a request across admin, user, and unauthenticated sessions in one step to spot authorization bugs.
- **Live shells & listeners** — keep persistent interactive shells, SSH/debugger sessions, and callback listeners alive while scanner output is automatically distilled into clean assets.
- **Controlled browser workbench** — drive a real Chrome/Chromium session with accessibility snapshots, screenshots, tabs, cookies, uploads/downloads, JS dialogs and console/HAR; route local and Fleet browser traffic through the scope gateway and kill-switch; watch live, take over, annotate and step through the action timeline from the `/remote` Browser workspace.
- **Plug-in platform (v3.3)** — operator-installed SHA-256/minisign-verified content packs (playbook/report), read-only MCP adapters, and optional C2 adapters (mock, Caldera REST, Sliver bridge) with per-task allowlists, per-call approval and full audit; operator-trusted signed third-party executables run in an OS sandbox (macOS Seatbelt / Linux bubblewrap; other platforms fail closed).
- **Codex-style updates** — one-line home nudge plus `/update` check→confirm→verified install flow; no more `check|force` options or multi-line startup instructions.
- **Optional real-browser bridge** — connect [opencode `browse`](https://github.com/anomalyco/browse) as an MCP server to drive your already-logged-in browser when you accept its boundary; it bypasses the PwnTerm egress scope/kill-switch, so it is not a replacement for the controlled workbench.
- **Scope & proxy kill-switch** — block off-limits targets before connecting; if your pinned proxy drops, active connections close and direct traffic locks immediately.
- **Real proof for every result** — findings carry captured requests, responses, and one-click reproduction commands, exportable as a self-contained evidence zip.
- **Optional `/remote` workspace** — zero open ports by default; open `/remote` anytime to view the board, assets, and proofs, or coordinate multiple remote boxes and jumpboxes from one page.

## Quick Reference

```bash
pwnterm                          # Start interactive CLI
pwnterm resume --last            # Resume the last interrupted session
pwnterm -p "Check auth on ..."   # One-shot non-interactive run
```

Inside the CLI, type `/` anytime for `/model`, `/remote`, `/resume`, `/report`, or `/jobs`.

## Development

```bash
make check   # format, vet, and tests
make lint    # linter
make web-ui  # optional web workspace tests & build
```

See [CONTRIBUTING.md](CONTRIBUTING.md) and [CHANGELOG.md](CHANGELOG.md).

## Security & License

For authorized security testing only. Report security issues via [GitHub Security Advisories](https://github.com/expiol/pwnterm/security/advisories/new) — see [SECURITY.md](SECURITY.md). Released under the [MIT License](LICENSE).
