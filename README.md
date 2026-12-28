<p align="center">
<picture>
<source srcset="https://pwnterm.sh/assets/pwnterm-wordmark-dark.svg" media="(prefers-color-scheme: dark)">
<source srcset="https://pwnterm.sh/assets/pwnterm-wordmark-light.svg" media="(prefers-color-scheme: light)">
<img src="https://pwnterm.sh/assets/pwnterm-wordmark-light.svg" alt="PwnTerm" width="520">
</picture>
</p>

<p align="center">
<strong>Red-team and authorized security assessment agent for your terminal.</strong><br/>
<sub>Lean by default, progressive on demand — persistent SQLite attack memory, fail-closed scope and proxy kill-switches, controlled Chrome with zero-MITM HTTPS capture, and 7 deterministic verification oracles.</sub>
</p>

<p align="center">
<a href="./README.zh-CN.md">简体中文</a> •
<a href="https://pwnterm.sh/">Website</a> •
<a href="https://pwnterm.sh/docs/">Docs</a> •
<a href="https://pwnterm.sh/docs/install-and-first-task/">Quick Start</a> •
<a href="https://pwnterm.sh/docs/verification-and-proof/">Oracles &amp; Proof</a> •
<a href="https://pwnterm.sh/docs/reference-commands-and-tools/">CLI &amp; 83 Tools</a>
</p>

<p align="center">
<a href="https://github.com/expiol/pwnterm/releases/latest"><img src="https://img.shields.io/github/v/release/expiol/pwnterm?style=flat-square&color=3a49a2" alt="latest release" /></a>
<a href="https://www.npmjs.com/package/pwnterm"><img src="https://img.shields.io/npm/v/pwnterm?style=flat-square&color=2563eb" alt="npm version" /></a>
<a href="https://pwnterm.sh/docs/"><img src="https://img.shields.io/badge/docs-pwnterm.sh%2Fdocs-0f766e?style=flat-square" alt="docs" /></a>
<a href="https://go.dev/"><img src="https://img.shields.io/badge/Go-1.26%2B-00ADD8?style=flat-square&logo=go&logoColor=white" alt="Go 1.26+" /></a>
<a href="./LICENSE"><img src="https://img.shields.io/badge/license-MIT-16a34a?style=flat-square" alt="MIT license" /></a>
</p>

<p align="center">
<img src="https://pwnterm.sh/assets/pwnterm-demo-3444cd35ad2a.gif" alt="PwnTerm interactive workflow demo" width="100%">
</p>

## Install

```bash
# macOS / Linux
curl -fsSL https://pwnterm.sh/install.sh | sh

# Windows (PowerShell)
irm https://pwnterm.sh/install.ps1 | iex

# Start
pwnterm
```

Also available via Homebrew (`brew tap expiol/tap && brew install pwnterm`), npm (`npm install -g pwnterm`), or Go (`go install github.com/expiol/pwnterm/cmd/pwnterm@latest`).

## Why PwnTerm?

| Capability | What it does |
| --- | --- |
| **Persistent hybrid attack memory** | Indexes hosts, routes, multi-role identities, hypotheses, and FTS5 HTTP traffic in SQLite (`platform.db`) alongside `~/.pwnterm/engagements/<PWN-N>/` JSONL rollouts, asciinema `.cast` recordings, and graph-native evidence; survives compaction via `pwnterm resume`. |
| **Lean default, on-demand arsenal** | Mounts only 15 core tools initially; loads 83 built-in primitives (`http_race_probe`, `raw_http_request`, `request_mutator`, `ad_triage`, `cloud_audit`, `bin_triage`, `id_flow_graph`, `code_route_recon`, ...) via `ToolSearch`, enforces two-layer default OPSEC tradecraft (`pwnterm-tradecraft`), and proposes missing CLI tools (`tool_install`) or plugins (`plugin_install`) with live `[y/N]` approval. |
| **7 deterministic oracles & proof** | Keeps model claims as `candidate` until verified by live Go oracles (`bola-diff`, `bfla-write`, `unauth-exposure`, `auth-boundary`, `oast-callback`, `boolean-diff`, `timing-diff`), adversarial `pwnterm review`, and token-free `pwnterm proof` capsules. |
| **Scope & proxy kill-switch** | Enforces versioned RoE, wildcard Target Gate, scope-drift alerts, and named proxy profiles at the socket layer — severing traffic immediately if a tunnel drops. |
| **Live shells & zero-MITM Chrome** | Drives persistent PTY/tmux sessions and a scope-routed Chrome workbench with automatic CDP HTTPS exchange capture, cookie sync, and Web takeover. |
| **Zero-key `/remote` & OS sandbox** | Opt in to coordinate SSH zero-port jumpboxes (`node` + `via`) without API keys on edge hosts, and run signed C2/MCP plugins inside macOS Seatbelt or Linux `bubblewrap`. |

## 3-Step Workflow

1. **Launch `pwnterm`** — Pick any model provider (DeepSeek, Claude, OpenAI, Gemini, Ollama/vLLM, or any compatible gateway) and optionally pin an egress proxy.
2. **Describe scope and goals in plain language** — Set allowed/excluded targets, import OpenAPI/GraphQL/gRPC specs or source routes, sync browser sessions, and test hypotheses. Missing external scanners (`ffuf`, `nuclei`, `nmap`, `sqlmap`, ...) or C2/MCP plugins can be proposed in-chat and installed upon your live `[y/N]` confirmation.
3. **Verify & deliver** — Run live oracles and `pwnterm review`, inspect via `/remote`, and export `standard` / `executive` / `technical` reports, offline-verifiable evidence ZIPs, or `pwnterm proof replay` capsules. Use `--readonly` or `--disallow-tools` for strictly non-mutating audit passes.

## Documentation

Full bilingual guides live at **[pwnterm.sh/docs](https://pwnterm.sh/docs/)**:

- **Getting Started**: [Install & First Engagement](https://pwnterm.sh/docs/install-and-first-task/) · [How It Works](https://pwnterm.sh/docs/how-it-works/) · [Everyday Use](https://pwnterm.sh/docs/everyday-use/)
- **Core Boundaries**: [Architecture & World Graph](https://pwnterm.sh/docs/architecture/) · [RoE & Proxy Profiles](https://pwnterm.sh/docs/egress-and-proxies/) · [Oracles & Proof Capsules](https://pwnterm.sh/docs/verification-and-proof/)
- **Workbenches & Extensions**: [Browser Workbench](https://pwnterm.sh/docs/browser-workbench/) · [/remote & Fleet](https://pwnterm.sh/docs/remote-and-fleet/) · [Plugins](https://pwnterm.sh/docs/plugins-overview/) · [OS Sandbox](https://pwnterm.sh/docs/os-sandbox/)
- **Reference**: [Paths & Config](https://pwnterm.sh/docs/reference-paths-and-config/) · [CLI & 80 Tools](https://pwnterm.sh/docs/reference-commands-and-tools/) · [Changelog](./CHANGELOG.md)

## Security & Development

```bash
make check   # format, vet, and unit/integration tests
make lint    # golangci-lint
make web-ui  # web workspace tests & production build
```

Built strictly for **authorized security testing**. Report vulnerabilities privately via [GitHub Security Advisories](https://github.com/expiol/pwnterm/security/advisories/new) ([SECURITY.md](./SECURITY.md) · [CONTRIBUTING.md](./CONTRIBUTING.md)).
