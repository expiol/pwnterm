# Optional `browser-use` bridge (MCP)

PwnTerm's default browser path is its built-in controlled Chrome engine (`browser` / `browser_agent` + the Web
workspace). The separate open-source [browser-use](https://github.com/browser-use/browser-use) Python project can
also be connected through PwnTerm's existing MCP support.

This is an **optional external bridge**, not a bundled Python engine and not a replacement for PwnTerm's scope
gateway/RoE/kill-switch. Browser Use drives its own (or your real) browser; PwnTerm's egress proxy, TrafficStore,
operator lease, annotations and timeline do not govern its traffic. Use it only when the operator accepts that
boundary. For authorized, scope-enforced work keep using the built-in `browser`/`browser_agent`.

## Install and connect

Browser Use's own docs currently pin an exact release and expose an MCP server over stdio (`browser_exec`):

```sh
# Example only: check the browser-use docs for the current pinned version / requirements.
uv tool install browser-use==1.0.12
browser-use login            # or set BROWSER_USE_API_KEY in your shell (never commit it)
```

Add a stdio MCP entry to PwnTerm's `~/.pwnterm/mcp.json` (or `$PWNTERM_MCP_CONFIG`):

```json
{
  "mcpServers": {
    "browseruse": {
      "command": "/Users/you/.local/bin/browser-use",
      "args": ["--mcp"]
    }
  }
}
```

Then verify from PwnTerm:

```sh
pwnterm mcp list
pwnterm mcp tools browseruse
```

The exposed tool appears as `mcp__browseruse__browser_exec` and is loaded through PwnTerm's normal MCP/ToolSearch
permission path. It runs Python against a persistent browser harness; it is **not** the same as
`browser_agent(engine=...)` in PwnTerm and does not use PwnTerm's AgentRunner or Browser hub. Mutating MCP tools
are confirmation-gated by PwnTerm's default permission policy; add explicit allow rules only for the calls you
need.

## What remains separate

- PwnTerm does not ship or auto-install browser-use; it is not required to build or run PwnTerm.
- Browser Use's cloud browser/login/API key, CAPTCHA solver and Python runtime are upstream responsibilities.
- There is no shared timeline, Web live view, operator lease or TrafficStore capture for Browser Use traffic.
- PwnTerm's own `browser_agent` is a browser-first Agent wrapper over the existing Runner; the optional
  `browser-use` Python engine is connected through MCP rather than compiled in. A native in-process engine
  adapter remains a separate follow-up.

References: [browser-use GitHub](https://github.com/browser-use/browser-use) and
[Browsing with the CLI](https://docs.browser-use.com/open-source/browser-use-cli).
