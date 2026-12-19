# Optional real-browser bridge: opencode `browse` (MCP)

PwnTerm's built-in `browser` tool is a **controlled, isolated Chrome** session routed through the PwnTerm
Egress Scope Gateway and RoE/kill-switch. That remains the default for authorized security work.

[anomalyco/browse](https://github.com/anomalyco/browse) is a separate open-source project (MIT) from the
opencode authors. It is a small native MCP relay plus a Chromium extension (Firefox beta) that lets agents drive
**your real browser** — your tabs, logins and extensions. It is not a browser engine bundled with PwnTerm. If you
need an existing logged-in browser session (for example a manual research workflow), you can connect browse as an
optional MCP server and use its tools alongside the built-in browser.

## Security boundary (read before enabling)

- browse does **not** route page subresources through PwnTerm's egress proxy; its documented `allowedOrigins`
  only constrains agent-driven navigations/tabs, not requests a page makes itself. PwnTerm's RoE pre-dial checks,
  kill-switch and TrafficStore will not cover browse traffic.
- browse runs in your real profile. Treat its tools as running with your browser's logins and local data.
- Use browse only when the operator explicitly accepts that boundary (e.g. manual/real-account tasks outside a
  controlled target scope). Keep the built-in controlled `browser` tool for scoped engagements.
- Never expose the browse relay beyond loopback/Tailscale; do not enable `browse set hostname 0.0.0.0` on an
  untrusted network. browse's own docs describe its relay token, pairing and CDP guardrails.
- PwnTerm's MCP tools are permission-checked (mutating MCP tools require confirmation in default mode unless
  allowed by policy). Add explicit allow rules only for the browse tools you actually need.

## Install and pair (user action)

Follow the upstream instructions (currently `curl -fsSL https://opencode.ai/browse/install | bash` or
`npx @opencode/browse install`). To install the binary without editing other agents' configs:

```sh
browse install --agent none
browse status
```

Then pair the Chromium extension (the installer opens the setup page; or run `browse pair` and enter the code).
Keep the real browser open while agents use it.

## Add it to PwnTerm's MCP config

PwnTerm reads `mcpConfig` servers from `~/.pwnterm/mcp.json` (or `$PWNTERM_MCP_CONFIG`), with the standard
`mcpServers` shape. Add an entry pointing at the installed `browse` binary; `--tools plain` exposes the individual
tools (navigate/snapshot/click/...) to PwnTerm (PwnTerm is not opencode's code-mode client):

```json
{
  "mcpServers": {
    "browse": {
      "command": "/Users/you/.local/bin/browse",
      "args": ["mcp", "--tools", "plain"]
    }
  }
}
```

Then check that PwnTerm sees them:

```sh
pwnterm mcp list
pwnterm mcp tools browse
```

Inside PwnTerm the tools appear as `mcp__browse__*` and load through the normal MCP/ToolSearch path. They are
**separate from** the `browser` tool, the Web Browser workspace, the operator lease and the action timeline. The
Web live view and annotations cannot control browse tabs, and browse sessions are not recorded in PwnTerm
TrafficStore. This is an explicit adapter bridge, not a replacement for the controlled workbench.

## What we took from browse's design

- **Visible-first snapshots with stable refs/selectors.** PwnTerm's `snapshot` now returns `elements[]` with a
  usable `selector` for visible interactive controls only. Hidden legacy inputs are not offered.
- **Fast, honest failure on stale selectors.** A hidden-only CSS selector (for example Baidu's old `#kw` after its
  homepage redesign) now fails in ~1–1.5s with an actionable message instead of hanging; `type` can fall back to
  the first visible editable field and reports `fallback: true`.
- **Bounded actions.** Every CDP action has a timeout (navigate 45s, others 20s); a stuck page/renderer no longer
  blocks a tool call forever.
- **Human handoff is a first-class step.** PwnTerm already exposes Take/Release control, a live frame and input
  (click/text/key/scroll) in the `/remote` Browser workspace. This is the analogue of browse's handoff: use it
  for logins/2FA/captcha while the agent waits. (The local engine is an isolated profile; it does not inherit your
  everyday logins.)

## Not adopted / still separate

PwnTerm does not shell out to browse, auto-install it, or merge its tools into the `browser` action schema.
browse's video recording, `handoff` tool, ref-addressed actions, WebMCP/emulation and real-profile features remain
upstream features of the optional MCP bridge. The controlled engine's replay is the action/annotation timeline;
a video-level recording is a separate follow-up.
