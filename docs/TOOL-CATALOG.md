# Tool Catalog

The embedded catalog lives at `internal/catalog/catalog.json` and is compiled
into the CLI. Each entry is an **adapter pack**, not a bundled binary:

- metadata: name, category, summary, homepage, tags, risk, `requires_scope`
- install recipes: `brew`, `apt`, `go`, `pipx`
- verify command
- usage patterns
- operating guidance for the agent (scope, noise, evidence, pitfalls)

## Categories

`recon`, `web`, `vuln`, `creds`, `ad`, `cloud`, `exploit`, `utility`.

## CLI

```bash
autopentest tools list [--category <cat>] [--installed]
autopentest tools search <query>
autopentest tools show <name>
autopentest tools install <name...> [--run] [--manager brew|apt|go|pipx]
autopentest tools uninstall <name...>
autopentest tools ai "<goal>" [--limit 6] [--run]
```

Installing without `--run` only writes the adapter instructions to
`~/.autopentest-go/skills/<name>/SKILL.md`; it never touches the host. With
`--run` the chosen package-manager recipe is executed after confirmation.

## AI-assisted selection

Inside a chat the agent can call:

- `list_tool_catalog` / `search_tool_catalog` / `get_tool_pack`
- `install_tool_pack` (`names`, `run`) — `run=true` triggers the operator
  confirmation gate.

`autopentest tools ai "<goal>"` runs a one-shot planner call with the catalog
index, validates that the model only selected existing pack names, prints the
recommendation and offers to install the adapters.

## Custom packs

Drop a JSON file in `~/.autopentest-go/tools/catalog.d/`:

```json
{
  "version": 1,
  "packs": [
    {
      "name": "my-scanner",
      "category": "vuln",
      "summary": "Internal scanner",
      "tags": ["internal"],
      "risk": "medium",
      "requires_scope": true,
      "install": [{"manager": "go", "command": "go install example.com/my-scanner@latest"}],
      "verify": "my-scanner --version",
      "usage": [{"title": "basic", "command": "my-scanner -u https://target"}],
      "adapter": "Use only inside task scope; save output and record findings."
    }
  ]
}
```
