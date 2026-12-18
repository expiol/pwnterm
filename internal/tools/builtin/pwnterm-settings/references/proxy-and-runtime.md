# Outbound Proxy Pinning & Runtime Settings

Use `configure_runtime` to inspect (`{"action":"status"}`) or update runtime settings live without restarting.

## 1. Hard-Pinned Outbound Proxy & Fail-Closed Kill-Switch

When an engagement requires traffic to exit through a specific SOCKS5/HTTP jumpbox, VPN proxy, or Burp/mitmproxy listener:

```json
{
  "action": "proxy",
  "proxy_action": "set",
  "proxy_url": "socks5h://127.0.0.1:1080",
  "proxy_include_llm": false,
  "proxy_save": false
}
```

- **Supported schemes**: `socks5://`, `socks5h://` (recommended — remote DNS through the tunnel), `http://`, `https://`.
- **Routing**: `http_request`, `traffic_replay_matrix`, `WebFetch`, `Bash` subprocesses, `session_open`/`session_exec` shells and stdio MCP servers use the Egress Scope Gateway → pinned upstream proxy.
- **`proxy_include_llm`**: defaults `false`; set `true` to send model provider requests through the same proxy.
- **Fail-closed**: on upstream disconnect PwnTerm never falls back to direct egress; it aborts active tool turns, severs sockets, terminates sessions, wipes scratchpad and locks egress (`LOCKED`). Recover with `{"proxy_action":"reconnect"}`; intentionally disable with `{"proxy_action":"clear"}` (also clears a saved proxy). `{"proxy_action":"toggle_llm"}` flips LLM routing.
- `proxy_save: true` persists the proxy to `~/.pwnterm/config.json`; otherwise it is session-only.
- Other `proxy_action` values: `status`, `reconnect`, `clear` / `off` / `disable`, `toggle_llm`.

## 2. Workflow, Permissions, Language, Context & Retry

All accepted by `configure_runtime` with `"action":"update"` (or inferred when update fields are present):

- `workflow`: `attack` | `recon` | `audit` | `analysis` | `report`.
- `permission_mode`: `default` | `acceptEdits` | `bypassPermissions` | `plan`. Escalating to `acceptEdits`/`bypassPermissions` asks for confirmation; use only when the operator explicitly requests it.
- `language`: preferred response language, e.g. `"简体中文"` or `"English"`.
- `prompt_style`: `auto` | `aggressive` | `relaxed` | `guarded`.
- `context_window`: model context window in **tokens** (e.g. `300000` for 300k or `1000000` for 1m; minimum `2048`; omit or `0` for auto model metadata). Auto-compaction triggers at `context_window - context_reserve_tokens`.
- `context_reserve_tokens`: tokens reserved for the model response (Pi-style; default `16384`).
- `keep_recent_tokens`: recent conversation tokens kept verbatim during compaction (Pi-style; default `20000`).
- Operators can also use `/context set 300k`, `/context set 1m`, `/context auto`, `/context reserve <n>`, `/context keep <n>`, or `pwnterm config set --context-window 300k`. The old `context_chars` field/flag/env is gone; legacy `contextChars` values migrate to tokens only when they fit the model window, and `PWNTERM_CONTEXT_WINDOW` / `PWNTERM_CONTEXT_TOKENS` are preferred over deprecated `PWNTERM_CONTEXT_CHARS`.
- `max_turns`: `0` = unlimited; set a positive cap only when requested.
- `cwd`: switch the session working directory (must exist).
- `mouse_select`: enable/disable terminal drag-to-copy selection (`true`/`false`).
- Retry controls: `retry_disabled` (bool), `retry_max` (agent retries; `0` disables), `retry_base_ms`, `retry_max_delay_ms`, `provider_retries`. There is no `fallbacks` / `retry_enabled` field on this tool.
- `compact_now: true` triggers compaction immediately.

## 3. Webhook Notifications

Managed with `notify_action` = `list` | `add` | `remove`:

```json
{
  "action": "notify",
  "notify_action": "add",
  "notify_kind": "webhook",
  "notify_name": "ops-slack",
  "notify_url": "https://hooks.slack.com/services/...",
  "notify_secret": "optional-signing-secret",
  "notify_events": ["all"]
}
```

- `notify_kind`: `webhook` (default) or `feishu`.
- Remove with `notify_action: "remove"` and `notify_id`.
- There are no `notify_webhook_url`, `notify_min_severity` or `notify_on_approval` fields.

## 4. MCP Servers

MCP servers are configured via the `/mcp` command or `pwnterm mcp ...` CLI subcommands; `configure_runtime` does not accept `mcp_action` fields. After an MCP server connects, its tools are deferred and discoverable through `ToolSearch` (for example query `"MCP"`).

## 5. Model & Provider Credentials (`/model`)

Switching providers, API keys or custom gateways is handled by the operator via `/model` in the TUI (or `pwnterm config set --profile ...`), so raw keys stay out of chat. Only LLM provider credentials stay outside `configure_runtime`.
