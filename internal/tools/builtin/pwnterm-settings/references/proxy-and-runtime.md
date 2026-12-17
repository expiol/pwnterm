# Outbound Proxy Pinning & Runtime Settings

Use `configure_runtime` to inspect (`{"action":"status"}`) or update runtime settings in real time without restarting the session.

## 1. Hard-Pinned Outbound Proxy & Fail-Closed Kill-Switch

When an engagement requires all traffic to exit through a specific SOCKS5/HTTP jumpbox, VPN proxy, or Burp/mitmproxy listener:

```json
{
  "proxy_action": "set",
  "proxy_url": "socks5h://127.0.0.1:1080",
  "proxy_include_llm": false,
  "proxy_save": false
}
```

- **Supported schemes**: `socks5://`, `socks5h://` (recommended — enforces remote DNS resolution through the SOCKS5 tunnel), `http://`, `https://`.
- **Full-coverage pinning**: Routes `http_request`, `traffic_replay_matrix`, `WebFetch`, `Bash` subprocesses, interactive `session_open`/`session_exec` shells, and stdio MCP servers through the local Egress Scope Gateway -> pinned upstream proxy.
- **LLM API traffic (`proxy_include_llm`)**: Defaults to `false` so model streaming stays fast and reachable even through internal-only SOCKS tunnels. Set `"proxy_include_llm": true` when the operator wants model provider requests routed through the same proxy too.
- **Fail-Closed Kill-Switch on Disconnect**:
  - PwnTerm probes the upstream proxy before pinning and continuously monitors dial/tunnel health.
  - If the upstream proxy drops mid-run, PwnTerm **never falls back to direct local IP**: it immediately aborts active tool turns, severs all active TCP/tunnel sockets, terminates persistent subprocess sessions, wipes `~/.pwnterm/scratchpad`, and locks outbound egress (`LOCKED`).
  - Recovery once the operator restores their tunnel: `{ "proxy_action": "reconnect" }`.
  - Intentionally disable proxy pinning and return to direct egress: `{ "proxy_action": "clear" }`.

## 2. Workflow Posture, Permissions, Language & Context Budget

All configurable via `configure_runtime`:

- **`workflow`**: `"attack"` (default offensive verification) | `"recon"` (low-noise asset mapping) | `"audit"` (white-box source-to-sink review) | `"analysis"` (threat hypothesis correlation) | `"report"` (assessment reporting).
- **`permission_mode`**:
  - `"default"` — prompts `[y/N/a]` for shell commands, intrusive tools, or L3 hypotheses (`a` approves for the active session).
  - `"acceptEdits"` — auto-approves local file edits while keeping command/network gates.
  - `"plan"` — read-only planning posture until `ExitPlanMode`.
  - `"bypassPermissions"` / `"dontAsk"` — change only when the operator explicitly asks.
- **`language`**: Preferred response language (e.g. `"简体中文"`, `"English"`).
- **`prompt_style`**: `"auto"` | `"aggressive"` | `"relaxed"` | `"guarded"`.
- **`context_chars`**: Auto-compaction character budget (minimum `2000`, default `300000`).
- **`max_turns`**: `0` means unlimited turns (default — no artificial turn cap); set `> 0` only if the operator explicitly requests a per-prompt cap.
- **`retry_enabled` / `retry_max`**: Toggle automatic transient API retry/backoff and fallback profile chaining (`fallbacks`: `["backup-profile"]`).

## 3. Webhook Notifications & MCP Servers

- **Webhook notifications** (Slack / Feishu / Discord / generic JSON webhook on verified high/critical findings or L3 approval blockers):
  ```json
  {
    "notify_webhook_url": "https://hooks.slack.com/services/...",
    "notify_min_severity": "high",
    "notify_on_approval": true
  }
  ```
- **MCP servers** (`stdio`, `sse`, or `http` — e.g. headless Ghidra, radare2, Semgrep, browser/Playwright):
  - Add & hot-connect immediately:
    ```json
    {
      "mcp_action": "add",
      "mcp_name": "semgrep",
      "mcp_type": "stdio",
      "mcp_command": "semgrep-mcp",
      "mcp_args": []
    }
    ```
  - Remove: `{ "mcp_action": "remove", "mcp_name": "semgrep" }`.

## 4. Model & Provider Credentials (`/model`)

- Switching LLM providers, pasting API keys, or adding custom OpenAI/Anthropic-compatible gateways (with automatic `/models` endpoint discovery) is handled by the operator via `/model` in the TUI (or `pwnterm config set --profile ...` in terminal) so secret keys are masked and never enter LLM context.
