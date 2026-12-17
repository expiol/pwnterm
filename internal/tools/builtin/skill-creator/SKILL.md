---
name: skill-creator
description: Create PwnTerm skills and custom tool adapter packs with progressive (on-demand) loading.
triggers: 创建 skill, 新建 skill, 自定义 skill, skill-creator, skill creator, SKILL.md, 工具适配器, catalog.d
priority: 5
---

# Creating PwnTerm skills

Use this skill when the operator wants to add a reusable skill or a custom red-team tool adapter pack.

## Skill layout

Skills live under `~/.pwnterm/skills/<name>/` and require `SKILL.md`:

```text
~/.pwnterm/skills/<name>/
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
triggers: optional, comma-separated, trigger phrases
priority: 10
---
```

`triggers` and `priority` are optional. PwnTerm's skill router auto-loads the
highest-priority trigger-matched top-level `SKILL.md` for the current operator
message; deeper reference files remain on demand. Use `triggers` for
high-signal phrases, not single common words.

## Progressive loading

The system prompt carries a compact skill catalog and auto-loads the
highest-priority trigger-matched top-level `SKILL.md` for the current operator
message. The rest stays on demand:

1. If a matching skill was not auto-loaded, call `Skill` with
   `{"skill_name": "<name>"}` to load `SKILL.md`.
2. Reads the bundled file list returned by the tool.
3. Loads only the needed reference/script with `Skill` and `"file": "references/..."` (or the `Read` tool).

Keep `SKILL.md` focused. Move large checklists, tables and examples into `references/` so context is spent only when needed.

## Custom tool adapter packs

Add JSON files under `~/.pwnterm/tools/catalog.d/*.json` using the same shape as the embedded catalog:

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

Validate the pack with `pwnterm tools show my-tool`, then install the adapter skill with `pwnterm tools install my-tool`. Only run install recipes (`--run`) after operator confirmation.
