---
name: pwnterm-config
description: Configure PwnTerm safely — model profiles, prompt style, context budget, permissions, workflows and adapter installation.
---

# PwnTerm configuration

Load this skill when the operator asks how to configure models, providers, prompt style, context budget, permissions, workflows or tool adapters.

## Precedence

Runtime settings resolve in this order (highest wins):

1. CLI flags such as `--model`, `--prompt-style`, `--context-chars`
2. Environment variables: `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `OPENAI_BASE_URL`, `ANTHROPIC_BASE_URL`, `PWNTERM_MODEL`, `PWNTERM_PROMPT_STYLE`, `PWNTERM_CONTEXT_CHARS`
3. Active profile in `~/.pwnterm/config.json` (mode 0600)
4. Built-in defaults

## Common configuration tasks

- Inspect effective settings (keys masked): `pwnterm config show`
- Create and activate a local/self-hosted profile:
  `pwnterm config set --profile local --provider openai --base-url http://127.0.0.1:11434/v1 --model qwen2.5-coder --default`
- Create an online profile:
  `pwnterm config set --profile cloud --provider anthropic --model claude-sonnet-4-20250514 --api-key <key> --default`
- Switch profile: `pwnterm config use <name>` or `/profile <name>` in the REPL
- Prompt template: `pwnterm config set --prompt-style auto|aggressive|guarded`
  - Preview with `pwnterm prompt show --style aggressive` / `guarded`
- Context budget: default `300000` characters; override in config or per session:
  `pwnterm config set --context-chars 300000`
  `PWNTERM_CONTEXT_CHARS=300000 pwnterm ...`
  `pwnterm --context-chars 300000 ...`
  In the REPL: `/context` shows usage and `/context set <chars>` or `/compact` compresses history.
- Permission mode: `pwnterm config set --permission-mode default|acceptEdits|bypassPermissions|plan|dontAsk`
- Workflow posture: `--workflow attack|recon|audit|analysis|report` or `/mode <name>`
- Tool adapters: `pwnterm tools list [category]`, `pwnterm tools search <query>`, `pwnterm tools show <name>`, `pwnterm tools install <name>` (adapter only), `pwnterm tools install <name> --run` (also run package-manager recipe). Verify with `pwnterm doctor`.

## Safety rules for the agent

- Never print raw API keys; show only masked output from `pwnterm config show`.
- Confirm with the operator before editing `config.json`, creating profiles, or running package-manager commands.
- Prefer the narrowest change; after editing, verify with `pwnterm config show` and `pwnterm doctor`.
- `--context-chars` must be at least 2000; large contexts cost more tokens and latency.
