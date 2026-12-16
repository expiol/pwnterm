---
name: skill-creator
description: Create AutoPentest Go skills and custom tool adapter packs with progressive (on-demand) loading.
---

# Creating AutoPentest Go skills

Use this skill when the operator wants to add a reusable skill or a custom red-team tool adapter pack.

## Skill layout

Skills live under `~/.autopentest-go/skills/<name>/` and require `SKILL.md`:

```text
~/.autopentest-go/skills/<name>/
├── SKILL.md              # short metadata + workflow instructions
├── references/           # long checklists, payload notes, references (loaded on demand)
├── scripts/              # helper scripts
└── assets/               # templates or wordlists
```

`SKILL.md` starts with frontmatter:

```markdown
---
name: my-skill
description: One concise sentence describing when to load this skill.
---
```

## Progressive loading

The system prompt lists only skill names and descriptions. The agent then:

1. Calls `Skill` with `{"skill_name": "<name>"}` to load `SKILL.md`.
2. Reads the bundled file list returned by the tool.
3. Loads only the needed reference/script with `Skill` and `"file": "references/..."` (or the `Read` tool).

Keep `SKILL.md` focused. Move large checklists, tables and examples into `references/` so context is spent only when needed.

## Custom tool adapter packs

Add JSON files under `~/.autopentest-go/tools/catalog.d/*.json` using the same shape as the embedded catalog:

```json
{
  "version": 1,
  "packs": [{
    "name": "my-tool",
    "category": "web",
    "summary": "One-line capability summary",
    "risk": "medium",
    "requires_scope": true,
    "install": [{"manager": "brew", "command": "brew install my-tool"}],
    "verify": "my-tool --version",
    "usage": [{"title": "Basic scan", "command": "my-tool --target https://example.com"}],
    "adapter": "Operating guidance, safety boundaries and when to use this tool."
  }]
}
```

Validate the pack with `autopentest tools show my-tool`, then install the adapter skill with `autopentest tools install my-tool`. Only run install recipes (`--run`) after operator confirmation.
