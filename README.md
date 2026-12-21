<p align="center">
<picture>
<source srcset="https://pwnterm.sh/assets/pwnterm-wordmark-dark.svg" media="(prefers-color-scheme: dark)">
<source srcset="https://pwnterm.sh/assets/pwnterm-wordmark-light.svg" media="(prefers-color-scheme: light)">
<img src="https://pwnterm.sh/assets/pwnterm-wordmark-light.svg" alt="PwnTerm" width="520">
</picture>
</p>

<p align="center">
<strong>An out-of-the-box red-team and security assessment agent for your terminal.</strong><br/>
<sub>General coding agents move fast, yet lose discovered hosts on context compaction, leak real IPs when a proxy drops, and report unverified prose. PwnTerm persists your engagement memory, enforces scope and fail-closed proxies, drives live shells and controlled browsers, and verifies findings with deterministic oracles.</sub>
</p>

<p align="center">
<a href="./README.zh-CN.md">简体中文</a> •
<a href="https://pwnterm.sh/">Website</a> •
<a href="https://pwnterm.sh/docs/">Docs</a> •
<a href="https://pwnterm.sh/docs/install-and-first-task/">Quick Start</a> •
<a href="https://pwnterm.sh/docs/verification-and-proof/">Oracles &amp; Proof</a> •
<a href="https://pwnterm.sh/docs/browser-workbench/">Browser</a> •
<a href="https://pwnterm.sh/docs/remote-and-fleet/">Fleet</a> •
<a href="https://pwnterm.sh/docs/plugins-overview/">Plugins &amp; Sandbox</a>
</p>

<p align="center">
<a href="https://github.com/expiol/pwnterm/releases/latest"><img src="https://img.shields.io/github/v/release/expiol/pwnterm?style=flat-square&color=3a49a2" alt="latest release" /></a>
<a href="https://www.npmjs.com/package/pwnterm"><img src="https://img.shields.io/npm/v/pwnterm?style=flat-square&color=2563eb" alt="npm version" /></a>
<a href="https://pwnterm.sh/docs/"><img src="https://img.shields.io/badge/docs-pwnterm.sh%2Fdocs-0f766e?style=flat-square" alt="docs" /></a>
<a href="https://go.dev/"><img src="https://img.shields.io/badge/Go-1.26%2B-00ADD8?style=flat-square&logo=go&logoColor=white" alt="Go 1.26+" /></a>
<a href="./LICENSE"><img src="https://img.shields.io/badge/license-MIT-16a34a?style=flat-square" alt="MIT license" /></a>
</p>

<p align="center">
<img src="https://pwnterm.sh/assets/pwnterm-demo-3444cd35ad2a.gif" alt="PwnTerm v3.5.0 interactive workflow demo" width="100%">
</p>

## Why PwnTerm?

| Capability | What it changes |
| --- | --- |
| **Persistent attack memory** | Keeps discovered assets, credentials, tested hypotheses, and dead ends across compaction; `pwnterm resume` continues interrupted runs cleanly. |
| **Oracle-verified proof** | Separates candidate leads from verified findings using live deterministic oracles, negative controls, and replayable Proof Capsules. |
| **Scope & proxy kill-switch** | Blocks off-limits targets, gates new wildcard hosts, routes named per-task proxy profiles, and locks direct traffic the moment a tunnel drops. |
| **Live shells & controlled browser** | Maintains persistent interactive shells, callback listeners, and a scope-routed Chrome workbench with live Web view, human takeover, and timeline. |
| **Zero-key `/remote` fleet** | Zero open ports by default; opt in to coordinate local machines, SSH zero-port workers, and internal jumpboxes (`node` + `via`) from one workspace. |
| **Signed & sandboxed plugins** | Extend with verified playbooks, report templates, read-only MCP adapters, and approval-gated C2 bridges inside OS sandboxes (macOS Seatbelt / Linux bubblewrap). |

## Quick Start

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

See the [Install & First Engagement](https://pwnterm.sh/docs/install-and-first-task/) and [RoE, Target Gate & Proxy Profiles](https://pwnterm.sh/docs/egress-and-proxies/) guides for setup details.

## How to Use

The workflow stays conversational from start to finish:

1. **Run `pwnterm`** and choose any model on first launch (DeepSeek, Claude, OpenAI, Gemini, local Ollama/vLLM, or any custom gateway).
2. **Describe your goal in plain language** — set target scope, pin a SOCKS5/HTTP proxy, import OpenAPI specs, or enroll remote SSH jumpboxes directly in chat.
3. **Inspect or take over anytime** — open `/remote` when you want the visual issue board, live multi-node CLI split view, controlled browser takeover, or structured Proof Vault.
4. **Export verified deliverables** — generate `standard`, `executive`, or `technical` reports, offline-verifiable evidence ZIPs, or replayable `pwnterm proof` capsules.

## How It Works

PwnTerm runs a 4-phase assessment loop backed by deterministic state and safety boundaries:

1. **Scope & Route** — Enforces Rules of Engagement, wildcard Target Gate approvals, and fail-closed proxy profiles before any socket dials.
2. **Explore & Distill** — Drives HTTP probes, multi-role auth comparisons, persistent shells, and controlled browsers while distilling scanner output into structured assets and trigger-loading 11 bug-hunt playbooks on demand.
3. **Verify with Oracles** — Records model assertions as candidates first; promotes findings to verified truth only through live deterministic oracles (with negative controls against soft-200 pages) or explicit operator confirmation.
4. **Deliver & Replay** — Packages redacted traffic, reproduction commands, endpoint-by-role coverage, and token-free Proof Capsules that anyone can replay after a fix (`pwnterm proof replay`).

## Plugins Quick Start (`v3.5.1+`)

Core PwnTerm works without plugins. Plugins are optional operator-configured integrations: real C2 (Caldera/Sliver), read-only MCP, playbooks and report templates.

```bash
# 1. See what real integrations exist and what each requires
pwnterm plugin catalog

# 2. Real C2: configure + sign/install/enable/grant in one step
pwnterm plugin setup c2-caldera --url https://caldera.example:8443 --task PWN-1
# or: pwnterm plugin setup c2-sliver --config ~/sliver.cfg --bridge-url https://bridge.example --task PWN-1

# 3. Bundled first-party plugins (offline): read-only CVE MCP / playbook / report
pwnterm plugin add mcp-cve-kb --task PWN-1

# 4. Your own plugin: sign, pack a single file, then verify + install + enable + grant
pwnterm plugin keygen --name team
pwnterm plugin pack ./my-plugin --key team
pwnterm plugin use ./my-plugin.pwnterm-plugin --task PWN-1

# 5. Diagnose readiness and show the exact next command
pwnterm plugin doctor c2-caldera --task PWN-1
```

`plugin setup` asks for the Caldera URL and API key; the key is stored only in `~/.pwnterm/plugin-env/<id>.env` (0600) and injected only into manifest-declared env refs — never in the manifest, lockfile, audit or logs (`--no-store` keeps it in your shell; `/plugin secret set|clear|list` manages the store).

Inside the TUI: `/plugin` shows status and real integration entry points, `/plugin catalog`, `/plugin setup c2-caldera ...`, `/plugin add mcp-cve-kb ...`, `/plugin secret set <id> <VAR>`, `/plugin doctor <id>`. When you ask for a capability the core tools do not cover, the agent can search the catalog (`plugin_search`) and **propose** an install (`plugin_install`); every install shows you a live approval card (id/version/signature/permissions/network/task) and proceeds only on your confirmation. API keys/tokens are entered only by the operator, never by the model. No marketplace and no auto-upgrade; executable plugins are signed, third-party binaries run only in the OS sandbox (macOS Seatbelt / Linux bubblewrap), and C2 execute/stop still requires per-call approval.

Deep technical architecture: [Plugin Platform Overview](https://pwnterm.sh/docs/plugins-overview/), [Authoring & Packing Plugins](https://pwnterm.sh/docs/plugins-authoring/), [OS Kernel Sandbox](https://pwnterm.sh/docs/os-sandbox/).

## Resources

| Need | Link |
| --- | --- |
| Read the 18-chapter technical manual | [Documentation Portal (`pwnterm.sh/docs`)](https://pwnterm.sh/docs/) |
| Understand the SQLite World Graph & compaction | [System Architecture & World Graph](https://pwnterm.sh/docs/architecture/) |
| Configure RoE, Target Gate, and named proxy profiles | [RoE, Target Gate & Proxy Profiles](https://pwnterm.sh/docs/egress-and-proxies/) |
| Understand candidate vs. oracle-verified findings | [Server Truth, Oracles & Proof Capsules](https://pwnterm.sh/docs/verification-and-proof/) |
| Explore 11 bug-hunt playbooks & OpenAPI coverage | [Playbooks & Endpoint×Role Coverage](https://pwnterm.sh/docs/playbooks-and-coverage/) |
| Drive controlled Chrome or zero-key jumpbox fleets | [Browser Workbench](https://pwnterm.sh/docs/browser-workbench/) · [/remote & Distributed Fleet](https://pwnterm.sh/docs/remote-and-fleet/) |
| Build and sandbox plugins, MCP, or C2 bridges | [Plugin Authoring](https://pwnterm.sh/docs/plugins-authoring/) · [Seatbelt & bubblewrap Sandbox](https://pwnterm.sh/docs/os-sandbox/) |
| Look up every file path, config key, CLI flag & 65 tools | [Appendix A: Paths & Config](https://pwnterm.sh/docs/reference-paths-and-config/) · [Appendix B: CLI & 65 Tools](https://pwnterm.sh/docs/reference-commands-and-tools/) |
| Track releases and security advisories | [Changelog](./CHANGELOG.md) · [Security Policy](./SECURITY.md) |

## FAQ

<details>
<summary><strong>How is PwnTerm different from coding agents like Claude Code, Codex, or Pi?</strong></summary>

Coding agents track source edits and lose discovered hosts, credentials, or dead-end paths when context compacts. PwnTerm persists your engagement graph across compaction, enforces network scope and proxy kill-switches at the socket layer, drives persistent shells and scope-routed browsers, and requires live evidence or oracle checks before calling a finding verified.

</details>

<details>
<summary><strong>Does PwnTerm open ports, send telemetry, or lock into one model vendor?</strong></summary>

No. Zero ports listen and zero telemetry is sent by default. Connect 20+ model providers or local Ollama/vLLM endpoints. The `/remote` web workspace and distributed `drone` workers start only when you opt in.

</details>

<details>
<summary><strong>How do remote jumpboxes and third-party plugins stay safe?</strong></summary>

Remote `pwnterm drone` nodes hold zero LLM API keys and zero databases, connecting over zero-port SSH (`--stdio`) or TLS-pinned reverse WebSockets with dual-end scope verification. Plugins require cryptographic verification, per-task grants, and OS kernel sandboxing (macOS Seatbelt / Linux bubblewrap) for third-party binaries.

</details>

<details>
<summary><strong>How do updates and offline verification work?</strong></summary>

Run `/update` inside the TUI (or `pwnterm update`) for a confirm-first, SHA-256-verified upgrade that respects your active proxy rules. Exported evidence bundles and Proof Capsules verify and replay offline via `pwnterm verify-bundle` and `pwnterm proof replay`.

</details>

## Security & Development

```bash
make check   # format, vet, and unit/integration tests
make lint    # golangci-lint
make web-ui  # web workspace tests & production build
```

PwnTerm is built strictly for **authorized security testing**. Report vulnerabilities privately via [GitHub Security Advisories](https://github.com/expiol/pwnterm/security/advisories/new) — see [SECURITY.md](./SECURITY.md) and [CONTRIBUTING.md](./CONTRIBUTING.md).

<p align="center">
<a href="https://pwnterm.sh/">pwnterm.sh</a> •
<a href="https://pwnterm.sh/docs/">Technical Docs</a> •
<a href="https://github.com/expiol/pwnterm/releases">Releases</a> •
<a href="./LICENSE">MIT License</a>
</p>
