---
name: pwnterm-settings
description: Progressive guide for PwnTerm runtime settings, fail-closed outbound proxy pinning, /remote Kanban & Evidence workspace, pwnterm hub cloud SSH deployment, MCP/notifications, and PWN-N board workflow.
triggers: /remote, pwnterm hub, pwnterm 的 /remote, remote local, remote的local, remote 工作台, remote工作台, 加载remote, 加载 remote, 打开remote, 打开 remote, 启动remote, 启动 remote, 远程工作台, 远程看板, 代理, 配代理, 配置代理, 设置代理, 出站代理, 出口代理, 全局代理, 模型代理, 走代理, 挂代理, proxy profile, proxy pin, pin proxy, outbound proxy, egress proxy, configure proxy, set proxy, http proxy, socks5 proxy, proxy_include_llm, mcp, pwn-n, kanban, 看板, notification, 通知, configure_runtime, configure_engagement
priority: 10
---

# PwnTerm Settings & Remote Control Guide

Load this skill whenever the operator asks in natural language to inspect or change PwnTerm settings, pin/manage an outbound proxy, launch `/remote`, connect or auto-deploy a cloud `pwnterm hub` over SSH, configure MCP servers or notifications, or organize `PWN-N` Kanban tasks and reports.

This skill covers **runtime operation only**. For compiling, rebuilding, packaging, or releasing PwnTerm itself (including the `/remote` Web UI source and `pwnterm-web-ui.tar.gz`), load `pwnterm-dev` instead.

## Progressive Loading Map (Load Only What You Need)

Keep context lean — call `Skill` with `skill_name: "pwnterm-settings"` and `file` set to ONLY the relevant reference:

1. **`references/remote-and-hub.md`** — Load when the operator asks about `/remote`, the local Web Kanban / Asset Map / Evidence Vault, mobile TLS 1.3 QR pairing, connecting to a remote `pwnterm hub`, or deploying `pwnterm hub` onto a cloud VPS via SSH.
2. **`references/proxy-and-runtime.md`** — Load when the operator asks to pin/reconnect/clear a `socks5`/`socks5h`/`http`/`https` outbound proxy, toggle LLM proxy routing, or configure workflow mode, permission mode, language, context budget, retries, webhook notifications, MCP servers, or CLI config profiles.
3. **`references/kanban-and-reports.md`** — Load when the operator asks to manage `PWN-1..N` Kanban issues, decompose parent/sub-tasks, move board columns, post milestone updates, adjust target scope/exclusions, or export Markdown/HTML/ZIP evidence bundles.

## Core Execution & Boundary Rules

- **Natural-language execution first**: Apply live session and workspace settings directly via `configure_runtime` or `configure_engagement` — never tell the operator to memorize CLI flags or slash DSLs.
- **Conversational outbound proxy setup (`probe` -> clarify scope -> `set`)**: When the operator asks to configure a proxy (e.g. "帮我配置 127.0.0.1:7890 代理"):
  1. First call `configure_runtime` with `action="proxy"`, `proxy_action="probe"`, `proxy_url="<url>"` to verify proxy handshake latency (auto-detecting `socks5h://` vs `http://` if scheme was omitted) and check whether the current Model API endpoint is reachable through it.
  2. If the probe fails, report the error and do not pin it. If it succeeds and the operator did not specify routing scope, report the probe result and ask concisely (via `AskUserQuestion` or 1 short question) whether they want **only testing/tool egress proxied** (`proxy_include_llm=false`, recommended default) or **both tools and Model API egress proxied** (`proxy_include_llm=true`, only if Model API probed `REACHABLE`), and whether to persist across restarts (`proxy_save=true`, default `false` session-only). If the operator already specified scope, apply immediately without extra questions.
  3. Pin the proxy via `configure_runtime` (`action="proxy"`, `proxy_action="set"`, `proxy_url="<resolved_url>"`, `proxy_include_llm=...`, `proxy_save=...`).
- **Model/API key boundary**: LLM provider credentials (`api_key`, `base_url`, active model selection) are the ONLY setting managed through the interactive `/model` picker (or `pwnterm config set` when explicitly requested on CLI) so raw API keys stay out of chat transcripts. Never echo raw API keys, runtime tokens (`pwn_rt_...`), or admin passwords unless returning the freshly generated admin password from an explicit `remote_action="deploy"` setup (deploy mints a runtime token server-side for the local CLI without printing it; the master token stays on the VPS).
- **Proxy credential hygiene**: Outbound proxy URLs containing `user:pass@` stay **session-only in memory** by default (`proxy_save=false`). Persist to `~/.pwnterm/config.json` only when the operator explicitly asks to save across restarts (`proxy_save=true`).
