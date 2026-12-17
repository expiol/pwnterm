---
name: pwnterm-settings
description: Progressive guide for PwnTerm runtime settings, fail-closed outbound proxy pinning, /remote Kanban & Evidence workspace, pwnterm hub cloud SSH deployment, MCP/notifications, and PWN-N board workflow.
---

# PwnTerm Settings & Remote Control Guide

Load this skill whenever the operator asks in natural language to inspect or change PwnTerm settings, pin/manage an outbound proxy, launch `/remote`, connect or auto-deploy a cloud `pwnterm hub` over SSH, configure MCP servers or notifications, or organize `PWN-N` Kanban tasks and reports.

## Progressive Loading Map (Load Only What You Need)

Keep context lean — call `Skill` with `skill_name: "pwnterm-settings"` and `file` set to ONLY the relevant reference:

1. **`references/remote-and-hub.md`** — Load when the operator asks about `/remote`, the local Web Kanban / Asset Map / Evidence Vault, mobile TLS 1.3 QR pairing, connecting to a remote `pwnterm hub`, or deploying `pwnterm hub` onto a cloud VPS via SSH.
2. **`references/proxy-and-runtime.md`** — Load when the operator asks to pin/reconnect/clear a `socks5`/`socks5h`/`http`/`https` outbound proxy, toggle LLM proxy routing, or configure workflow mode, permission mode, language, context budget, retries, webhook notifications, MCP servers, or CLI config profiles.
3. **`references/kanban-and-reports.md`** — Load when the operator asks to manage `PWN-1..N` Kanban issues, decompose parent/sub-tasks, move board columns, post milestone updates, adjust target scope/exclusions, or export Markdown/HTML/ZIP evidence bundles.

## Core Execution & Boundary Rules

- **Natural-language execution first**: Apply live session and workspace settings directly via `configure_runtime` or `configure_engagement` — never tell the operator to memorize CLI flags or slash DSLs.
- **Model/API key boundary**: LLM provider credentials (`api_key`, `base_url`, active model selection) are the ONLY setting managed through the interactive `/model` picker (or `pwnterm config set` when explicitly requested on CLI) so raw API keys stay out of chat transcripts. Never echo raw API keys, runtime tokens (`pwn_rt_...`), or admin passwords unless returning freshly minted credentials from an explicit `remote_action="deploy"` setup.
- **Proxy credential hygiene**: Outbound proxy URLs containing `user:pass@` stay **session-only in memory** by default (`proxy_save=false`). Persist to `~/.pwnterm/config.json` only when the operator explicitly asks to save across restarts (`proxy_save=true`).
