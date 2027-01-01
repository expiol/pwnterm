# Outbound Proxy Pinning & Runtime Settings

Use `configure_runtime` to inspect (`{"action":"status"}`) or change runtime settings live without restarting the session.

`action` accepts `status` | `update` | `proxy` | `compact` | `notify` | `remote` (`remote` is covered in `remote-and-hub.md`). When `action` is omitted, PwnTerm infers it: `proxy_action`/`proxy_url` implies `proxy`; `notify_action` implies `notify`; `remote_action` implies `remote`; `compact_now` alone implies `compact`; other update fields imply `update`; otherwise `status`. Prefer setting `action` explicitly in tool calls.

## 1. Hard-Pinned Outbound Proxy & Fail-Closed Kill-Switch

When the operator asks in natural language to configure or switch an outbound proxy (SOCKS5/HTTP jumpbox, Clash/Mihomo, VPN proxy, or Burp/Caido listener), follow this 3-step agent workflow:

1. **Pre-flight connectivity probe (`proxy_action="probe"`)** — always probe first before pinning. `probe` checks TCP/TLS/SOCKS5 handshake latency, auto-detects `socks5h://` vs `http://` when the operator gave a bare `host:port`, and verifies whether the active Model API host is reachable through the proxy:

```json
{
  "action": "proxy",
  "proxy_action": "probe",
  "proxy_url": "socks5h://127.0.0.1:7890"
}
```

2. **Clarify routing scope if unspecified** — if the probe succeeds and the operator did not specify whether Model API requests should also use the proxy, report the probe latency and ask concisely (via `AskUserQuestion` or one short question):
   - **Tools & testing traffic only (`proxy_include_llm=false`, recommended default)**: all recon/exploit tools, `http_request`, replay matrix, `Bash`, PTY sessions, and stdio MCP exit strictly via the proxy (with fail-closed kill-switch), while the Model API stays direct.
   - **Tools + Model API (`proxy_include_llm=true`)**: routes LLM provider API traffic through the proxy as well so all outbound IPs match (only offer when probe reported Model API `REACHABLE`; if `UNREACHABLE`, warn the operator and keep `proxy_include_llm=false`).
   - Optionally ask whether to keep it **session-only in memory** (`proxy_save=false`, default) or **save across restarts** (`proxy_save=true`). If the operator already stated their preference, skip asking and proceed directly to step 3.

3. **Pin the proxy (`proxy_action="set"`)**:

```json
{
  "action": "proxy",
  "proxy_action": "set",
  "proxy_url": "socks5h://127.0.0.1:1080",
  "proxy_include_llm": false,
  "proxy_save": false
}
```

- **`proxy_action`**: `status` | `probe` | `set` | `reconnect` | `clear` | `toggle_llm`.
- **Supported URL schemes**: `socks5://`, `socks5h://` (recommended — remote DNS through the tunnel), `http://`, `https://`.
- **Routing**: `http_request`, `traffic_replay_matrix`, `WebFetch`, `Bash` subprocesses, `session_open`/`session_exec` shells and stdio MCP servers use the local Egress Scope Gateway → pinned upstream proxy.
- **`proxy_include_llm`**: defaults `false` (only testing/tool egress is proxied). Set `true` to also send model provider requests through the pinned proxy.
- **`proxy_save`**: defaults `false` (session-only in memory, cleared on exit). Set `true` to persist the endpoint and LLM flag to `~/.pwnterm/config.json` (mode 0600) under `proxy.url` / `proxy.includeLlm`:

```json
{
  "proxy": {
    "url": "socks5h://127.0.0.1:1080",
    "includeLlm": false
  }
}
```

- **Fail-closed**: if the upstream proxy disconnects, PwnTerm never falls back to direct egress. It aborts active tool turns, severs sockets, closes sessions/subprocesses, wipes the managed scratchpad, pauses the active task and locks egress (`LOCKED`). Proxy credentials are redacted in status and approval output.
- **Recovery**: once the tunnel is healthy, re-probe and unlock with `reconnect`; intentionally disable pinning with `clear` (also removes any saved proxy from `config.json`). Switching an already-pinned endpoint to a different URL, or clearing a pinned/locked proxy, asks the operator to confirm.

```json
{ "action": "proxy", "proxy_action": "status" }
```

```json
{ "action": "proxy", "proxy_action": "reconnect" }
```

```json
{ "action": "proxy", "proxy_action": "clear" }
```

```json
{ "action": "proxy", "proxy_action": "toggle_llm", "proxy_include_llm": true }
```

`toggle_llm` flips LLM routing; when `proxy_include_llm` is provided it sets that value explicitly. `/proxy` exposes the same controls: `/proxy status`, `/proxy <url> [--include-llm] [--save]`, `/proxy llm [on|off|toggle]`, `/proxy save`, `/proxy reconnect`, `/proxy clear`, `/proxy custom`.

**Named Proxy Profiles (v3.2)** are separate from the global pin: the operator defines `proxyProfiles` in the 0600 `config.json` (URL with `${ENV}` credentials, optional `remoteDns`, `allowedTasks`) and binds per-task defaults/allowlists. Network tools (`http_request`, `traffic_replay_matrix`, `WebFetch`, `Bash`, `session_open`, `browser open`, `Agent`/`browser_agent`) accept an optional `proxy_profile=<id>` (execution/session/run override; never a raw URL). Overrides require a bound task whose `allowed_proxy_profiles` contains the id (or whose default is the id); the agent cannot widen the allowlist — task-policy changes via `configure_engagement(default_proxy_profile=…, allowed_proxy_profiles=…)` always require explicit interactive operator confirmation. The operator manages bindings with `/proxy profiles` and `/proxy task …`, and can `/proxy profile reconnect <id>` for a failed profile. A locked global `/proxy` kill-switch denies all profile routes; profile failures fail closed without falling back to the global/default route. Profile selection never bypasses RoE/scope, WAF cooldown or rate limits. Passing `proxy_profile` to any other tool (including MCP tools) or combining it with `node`/`via` is an explicit error. Use `/proxy profiles` / `/proxy task` and the operator config reference for the schema and limits.

## 2. Runtime Settings (`action="update"` or `"compact"`)

All settings below are accepted by `configure_runtime` with `"action": "update"`:

```json
{
  "action": "update",
  "prompt_style": "auto",
  "workflow": "attack",
  "permission_mode": "default",
  "max_turns": 100,
  "context_window": 300000,
  "context_reserve_tokens": 16384,
  "keep_recent_tokens": 20000,
  "language": "English",
  "cwd": "/path/to/project",
  "mouse_select": false,
  "retry_disabled": false,
  "retry_max": 3,
  "retry_base_ms": 2000,
  "retry_max_delay_ms": 60000,
  "provider_retries": 0,
  "compact_now": false
}
```

- **`prompt_style`**: `auto` | `aggressive` | `relaxed` | `guarded`.
- **`workflow`**: `attack` | `recon` | `audit` | `analysis` | `report`.
- **`permission_mode`**: `default` | `acceptEdits` | `bypassPermissions` | `plan`. Escalating to `acceptEdits` or `bypassPermissions` asks for operator confirmation; only do that when the operator explicitly requests it.
- **`language`**: preferred response language, e.g. `"简体中文"` or `"English"`; empty string means automatic.
- **`max_turns`**: maximum agent loop turns per prompt (`0` = unlimited).
- **`context_window`**: model context window in **tokens** (e.g. `300000` for 300k, `1000000` for 1m). Omit or set `0` for auto-detection from provider/model metadata; any positive explicit value must be at least `2048` tokens. Auto-compaction triggers at `context_window - context_reserve_tokens`.
- **`context_reserve_tokens`**: tokens reserved below the window for the model response (default `16384`).
- **`keep_recent_tokens`**: recent conversation tokens kept verbatim during compaction (default `20000`).
- **`cwd`**: switch the active session working directory; it must exist and be a directory, and is added to the permitted working directories.
- **`mouse_select`**: `true` enables drag-to-copy selection; mouse capture disables native terminal trackpad/wheel scrolling.
- **Retry controls**: `retry_disabled` (bool), `retry_max` (max agent retries; `0` disables), `retry_base_ms` (default `2000`), `retry_max_delay_ms` (default `60000`), `provider_retries` (provider HTTP retry count, default `0`). Keep values non-negative. Provider retries remain opt-in; transient model failures are normally retried by the agent loop and fallback profiles.
- **Provider timeout controls** (environment): `PWNTERM_API_TIMEOUT` (non-streaming request total, default `60s`), `PWNTERM_RESPONSE_HEADER_TIMEOUT` (streaming response headers, default `90s`), `PWNTERM_STREAM_IDLE_TIMEOUT` (max inactivity between stream body reads, default `90s`), `PWNTERM_STREAM_TIMEOUT` (streaming request total, default `10m`). A stalled stream fails as a retryable interruption instead of holding the run; set a larger value for unusually slow providers. Zero/invalid env values fall back to the defaults.
- **`compact_now`**: set `true` to compact older conversation turns immediately as part of an `update`; `{"action":"compact"}` does the same without other changes.

```json
{ "action": "compact" }
```

Slash/CLI equivalents:

- Context: `/context` (status), `/context set 300k`, `/context set 1m`, `/context set auto`, `/context auto`, `/context 300k`, `/context reserve <tokens|auto>`, `/context keep <tokens|auto>`.
- Persistent config: `pwnterm config set --context-window 300k`, `--context-reserve-tokens <n>`, `--keep-recent-tokens <n>`, `--workflow <mode>`, `--prompt-style <style>`, `--permission-mode <mode>`, `--max-turns <n>`, `--language <lang>`, `--no-retry`, `--retry-max <n>`, `--retry-base-ms <n>`, `--retry-max-delay-ms <n>`, `--provider-retries <n>`.
- Environment: `PWNTERM_CONTEXT_WINDOW` / `PWNTERM_CONTEXT_TOKENS` (preferred), `PWNTERM_CONTEXT_RESERVE_TOKENS`, `PWNTERM_KEEP_RECENT_TOKENS`. Legacy character-budget settings (`contextChars` in `config.json` and `PWNTERM_CONTEXT_CHARS`) are still honoured for migration: they are interpreted as tokens only when they fit the model window; oversized values are capped to the model window (env) or fall back to automatic model metadata (config).

## 3. Webhook & Feishu Notifications

Managed with `notify_action` = `list` | `add` | `remove`:

```json
{
  "action": "notify",
  "notify_action": "add",
  "notify_kind": "webhook",
  "notify_name": "ops-slack",
  "notify_url": "https://hooks.slack.com/services/...",
  "notify_secret": "optional-signing-secret",
  "notify_events": ["finding", "approval_requested", "report_generated", "task_done"]
}
```

```json
{
  "action": "notify",
  "notify_action": "add",
  "notify_kind": "feishu",
  "notify_name": "sec-feishu",
  "notify_url": "https://open.feishu.cn/open-apis/bot/v2/hook/...",
  "notify_events": ["all"]
}
```

```json
{ "action": "notify", "notify_action": "list" }
```

```json
{ "action": "notify", "notify_action": "remove", "notify_id": "nch_..." }
```

- **`notify_kind`**: `webhook` (default) or `feishu`.
- **`notify_name` and `notify_url`** are required for `add`; `notify_url` must be an absolute `http(s)` URL. Adding a channel through `configure_runtime` asks for operator confirmation.
- **`notify_events`**: defaults to `["all"]`; valid event names are `finding`, `approval_requested`, `report_generated`, `task_done`, or `all` / `*`.
- **`notify_secret`**: optional HMAC-SHA256 signing secret; when set, webhook requests carry `X-PwnTerm-Signature: sha256=<hex>` over the request body. Feishu channels receive a `msg_type: "text"` payload instead of the raw event JSON.
- **`notify_id`** is required for `remove` (use the ID returned by `list`/`add`).
- Channels are stored in `~/.pwnterm/platform.db`. Events are dispatched only while a notification bridge is running: the local `/remote` companion, `pwnterm daemon`, or `pwnterm hub` process.
- CLI equivalents: `pwnterm notify list`, `pwnterm notify add <name> <url> --kind webhook|feishu --secret <s> --events <e1,e2>`, `pwnterm notify remove <channel-id>`.

## 4. MCP Servers

MCP servers are configured by editing `~/.pwnterm/mcp.json` (or the file named by `PWNTERM_MCP_CONFIG`), not through `configure_runtime`:

```json
{
  "mcpServers": {
    "semgrep": {
      "type": "stdio",
      "command": "semgrep-mcp",
      "args": [],
      "env": {
        "SEMGREP_LOG_LEVEL": "info"
      }
    },
    "playwright": {
      "type": "http",
      "url": "https://mcp.example.test/mcp",
      "headers": {
        "Authorization": "Bearer ${MCP_TOKEN}"
      }
    }
  }
}
```

- **Transports**: `stdio` (the default when `type` is omitted; requires `command`, optional `args`/`env`), `http`, `sse` and `ws` (require `url`; optional `headers`/`headersHelper`, plus `oauth` on HTTP and SSE). IDE/SDK transport variants are also recognized. Environment variables in `command`, `args`, `env` and URLs are expanded.
- **Lifecycle**: configured servers are connected at session start; a failing server is reported as a warning and does not abort startup. Each remote tool is exposed to the agent as `mcp__<server>__<tool>`. MCP tools are deferred; load them on demand with `ToolSearch` (for example query `"MCP"`). Mutating or unannotated MCP tools require operator confirmation.
- **Inspection**: `pwnterm mcp list` shows configured servers and their transport types; `pwnterm mcp tools` connects and lists available MCP tools. There is no `/mcp` slash command, and `configure_runtime` does not add, remove or reconnect MCP servers.
- Stdio MCP server subprocesses inherit the pinned outbound egress proxy environment when proxy pinning is active.

## 5. Model & Provider Credentials (`/model`)

Switching providers, API keys, models or custom gateways is handled by the operator via `/model` in the TUI or `pwnterm config set --profile <name> --provider ... --model ... [--api-key ...] [--base-url ...]`, so raw keys stay out of chat. API keys live in `~/.pwnterm/config.json` (mode 0600) and are masked by `pwnterm config show` / `pwnterm config profiles`. Model provider credentials and profile selection stay outside `configure_runtime` (as does MCP server configuration); all proxy pinning and `proxy_include_llm` routing are configured directly by the agent via `configure_runtime` (`action="proxy"`).
