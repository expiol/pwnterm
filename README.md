# PwnTerm

**The red-team agent for your terminal. Persistent engagement memory, interactive PTY sessions, enforced scope & proxy kill-switch, and verifiable evidence bundles — in one static binary.**

[pwnterm.sh](https://pwnterm.sh) · [English](README.md) · [简体中文](README.zh-CN.md)

[![Website](https://img.shields.io/badge/website-pwnterm.sh-3a49a2?style=flat-square)](https://pwnterm.sh)
[![Release](https://img.shields.io/github/v/release/expiol/pwnterm?style=flat-square)](https://github.com/expiol/pwnterm/releases/latest)
[![npm](https://img.shields.io/npm/v/pwnterm?style=flat-square)](https://www.npmjs.com/package/pwnterm)
[![Go](https://img.shields.io/badge/Go-1.26%2B-00ADD8?style=flat-square&logo=go)](https://go.dev/)
[![License](https://img.shields.io/badge/license-MIT-3a49a2?style=flat-square)](LICENSE)

![PwnTerm interactive CLI demo](docs/assets/pwnterm-demo-640a46c849b9.gif)

## Install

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

First launch opens the model picker — connect DeepSeek, Claude, OpenAI, Gemini, local Ollama/vLLM, or any custom gateway, then work in plain language.

## Why PwnTerm

- **Engagement memory & crash resume** — assets, identities, hypotheses, and findings survive context compaction; `pwnterm resume` recovers interrupted runs without repeating destructive steps.
- **Enforced Rules of Engagement** — set allowed targets, off-limits paths, and time windows in plain language or `--roe`; out-of-scope requests are blocked before dialing.
- **Fail-closed proxy kill-switch** — pin tools, subprocesses, and sessions to `socks5` / `http`; if the tunnel drops, active connections close and direct egress locks.
- **Interactive PTY & callbacks** — drive persistent PTY/tmux shells, SSH/debugger sessions, and callback listeners alongside CLI tools and scanner ingest (`subfinder`, `httpx`, `naabu`, `nuclei`, `nmap`).
- **Multi-role auth replay** — replay one request across `admin`, `user`, and unauthenticated roles in a single call to prove BOLA/IDOR diffs.
- **Proof, not prose** — findings and completion require linked HTTP or command evidence, exported as an offline-verifiable ZIP (`pwnterm report bundle` · `pwnterm verify-bundle`).
- **Untrusted target isolation** — strips terminal control sequences and blocks target-triggered access to host credentials (`~/.ssh`, cloud keys).
- **Optional `/remote` board & multi-machine fleet** — zero open ports by default; opt in anytime to control local and remote machines (jumpboxes, cloud workers, callback hosts over zero-port SSH or reverse WSS) from one board, asset map, and evidence vault.

## Common Commands

Everything works in natural language, or use direct commands when scripting:

```bash
pwnterm                                  # Interactive TUI (Esc interrupt · Ctrl+B background)
pwnterm --roe roe.yaml                   # Run with operator-ratified Rules of Engagement
pwnterm resume --last                    # Resume an interrupted or crashed engagement run
pwnterm verify-bundle evidence.zip       # Verify an exported evidence bundle offline
pwnterm -p "Check auth headers on ..."   # One-shot non-interactive mode (--json for CI)
```

Inside the TUI, type `/` anytime for `/model`, `/proxy`, `/roe`, `/resume`, `/report`, `/remote`, or `/jobs`.

## Development

```bash
make check   # gofmt + go vet + tests
make race    # race detector
make lint    # golangci-lint
make web-ui  # optional React workspace tests & build
```

See [CONTRIBUTING.md](CONTRIBUTING.md) and [CHANGELOG.md](CHANGELOG.md) for workflow and release history.

## Security & License

PwnTerm is for authorized security testing only. Report vulnerabilities privately via [GitHub Security Advisories](https://github.com/expiol/pwnterm/security/advisories/new) — see [SECURITY.md](SECURITY.md). Released under the [MIT License](LICENSE).
