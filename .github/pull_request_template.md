## Summary

<!-- What changed and why? Link related issues with "Fixes #123" or an advisory when relevant. -->

## Changes

-

## Testing

<!-- Check the commands you actually ran; list anything you could not run and why. -->

- [ ] `go test ./cmd/... ./internal/... -count=1`
- [ ] `make lint`
- [ ] `make race` (for concurrency, tasks, sessions, MCP, or process-handling changes)
- [ ] `make eval` (for prompt, tool exposure, tool-loading, TUI, or token-accounting changes)
- [ ] `npm --prefix web-ui ci && npm --prefix web-ui run build` (when `web-ui/` changed; includes `tsc -b` typecheck)
- [ ] `bash -n scripts/*.sh` (when shell scripts changed); formula checked with `scripts/render-brew-formula.sh`
- [ ] Tests added or updated for behavior and security changes

## Security checklist

- [ ] No API keys, tokens, `~/.pwnterm` state, client data, or real target artifacts are included.
- [ ] Fail-closed defaults (permission policy, scope/egress gateway, approval ownership, remote auth, Web bundle verification, secret masking, bounded background tasks) are preserved or strengthened; any change is documented and tested.
- [ ] New tools, commands, config, or provider adapters remain scope- and approval-aware, bound their output, and use loopback/owned fixtures and synthetic data in tests.
- [ ] Documentation updated where user-visible: `README.md` and `README.zh-CN.md`, `CHANGELOG.md`, `docs/`, and builtin tool references as needed.
- [ ] This PR does not disclose a security vulnerability publicly (see `SECURITY.md`).

## Breaking changes and upgrade notes

<!-- e.g. new approval prompts, changed scope rules, exit codes, config migrations -->
