# Contributing to PwnTerm

Thanks for helping improve PwnTerm. This guide covers development setup, the checks we expect before a pull request, and the security constraints that apply to an offensive security tool.

By contributing, you agree that your contributions are licensed under the [MIT License](LICENSE). **No CLA and no DCO sign-off are required.** Please be respectful and keep discussions technical; harassment or abuse is not tolerated.

## Security first

PwnTerm is a red-team tool for **authorized** security testing. Contributions must keep its safety boundaries intact:

- **Report vulnerabilities privately.** Follow [SECURITY.md](SECURITY.md) — do not open a public issue or PR for a suspected vulnerability.
- **Never commit or paste real sensitive data**: API keys, tokens, `~/.pwnterm` state, target credentials, client data, prompts, traffic captures, or evidence bundles. See `.gitignore`; when in doubt, use synthetic data.
- **Keep tests offline and hermetic.** Use loopback servers, the mock provider, and `t.TempDir()` / temporary `PWNTERM_HOME` directories. Never point tests, evals, or CI at third-party systems, and never require a real provider key for the default test suite.
- **Preserve fail-closed defaults.** The default permission policy, scope/egress gateway, shell safety classifier, proxy-bypass blocks, approval `promptId` ownership, daemon auth/CSRF/Origin guards, Web bundle verification, credential masking, and bounded background tasks exist to protect operators and their targets. Do not add silent fallbacks or bypasses. If you must change one of these behaviors, explain the security rationale, add regression tests (positive and negative), and update the security docs and `CHANGELOG.md`.
- **New tools and commands must be scope- and approval-aware.** Enforce the active engagement scope, route HTTP through the egress gateway, request approval where the permission policy requires it, mask secrets in prompts/output, bound output sizes, and make long-running work cancellable and bounded.
- **Provider adapters must fail closed.** Resolve the provider before credentials, never fall back to a different provider's key or endpoint, validate responses/streams, and never send credentials anywhere except the configured endpoint.
- **Authorized use only.** PwnTerm's controls help operators stay in scope; they do not grant authorization. Do not add features whose purpose is to bypass authorization or anti-abuse controls on third-party systems.
- **Minimize new dependencies and outbound traffic.** Prefer the standard library; new dependencies must be justified and keep the `CGO_ENABLED=0` static release builds working. Any new outbound call (update checks, telemetry, etc.) must be documented and disableable.

## Development setup

Prerequisites:

- **Go 1.26.5** — `go.mod` requires Go 1.26; CI pins 1.26.5.
- **Node.js 20** and npm — required only when changing `web-ui/`; release builds use Node 20.
- **Python 3** — optional, for `scripts/eval/run_e2e.py`.
- **golangci-lint v2** — `make tools` installs the linter; CI pins `v2.12.2` (`golangci-lint run ./cmd/... ./internal/...`).

Clone and build:

```bash
git clone https://github.com/expiol/pwnterm.git
cd pwnterm
make cli      # build ./pwnterm
make check    # gofmt + go vet + tests
```

Runtime state (config, SQLite attack graph, installed tool adapters, scratch files) lives under `~/.pwnterm`. Use a temporary `PWNTERM_HOME` when testing so you do not touch your real workspace.

## Tests and checks

Run the checks that match your change. The full local gate:

```bash
go test ./cmd/... ./internal/... -count=1
make lint
```

| Change | Command |
| --- | --- |
| Go code (default) | `go test ./cmd/... ./internal/... -count=1` (`make test`) |
| Formatting / vet / tests | `make check` |
| Lint | `make lint` |
| Concurrency, tasks, sessions, MCP, process handling | `make race` |
| Prompt, tool exposure, tool loading, TUI, token accounting | `make eval` |
| Web UI (`web-ui/`) | `npm --prefix web-ui ci && npm --prefix web-ui run build` (`make web-ui`) |
| Shell scripts | `bash -n scripts/*.sh` and, when changing formula output, `bash scripts/render-brew-formula.sh <version> <checksums.txt>` |
| Eval helpers (`scripts/eval/`) | `python3 -m py_compile scripts/eval/*.py` |
| Release build (optional, slow) | `make dist VERSION=1.2.0` |

Notes:

- `npm --prefix web-ui run build` runs `tsc -b` (typecheck) followed by `vite build`, so it covers both typechecking and bundling. `npm ci` requires network access; `web-ui/node_modules/` and `web-ui/dist/` are git-ignored.
- `make eval` is the deterministic mock-provider suite (no API key needed). Real-provider E2E evaluation consumes API tokens and is described in [docs/EVAL.md](docs/EVAL.md); it reads keys through a temporary `PWNTERM_HOME` and must never print or persist them.
- CI runs gofmt, `go vet`, build, tests with coverage, race tests, and golangci-lint. Also run the `web-ui` build locally when you touch `web-ui/`.

## Branch and pull request flow

1. Open an issue first for large features or behavior changes so scope and security implications can be discussed. Use the issue templates; **never** file a public issue for a vulnerability.
2. Branch from `main` (or from the active release branch if a maintainer asks, for example `v1.2.0-dev` while a release is being prepared). Keep branches focused: one logical change per PR.
3. Add or update tests for behavior changes and security fixes. Include both the behavior you want and the failure mode you are preventing.
4. Update documentation when user-visible behavior, flags, commands, tools, config, or security boundaries change:
   - `README.md` and `README.zh-CN.md` (keep them in sync);
   - `CHANGELOG.md` for notable user-visible changes;
   - `docs/ARCHITECTURE.md` for architecture/security-model changes;
   - `docs/EVAL.md` for prompt/tool-surface/token-accounting changes;
   - reference docs under `internal/tools/builtin/` when tool schemas or actions change.
5. Open the PR against `main` (or the announced release branch) and fill in the PR template, including the checks you ran and any security impact.
6. Make sure CI is green and address review comments. Maintainers merge once the change is reviewed and checks pass.

## Commit style

Use [Conventional Commits](https://www.conventionalcommits.org/) with an optional scope, matching the existing history:

```text
feat(harness): add Ctrl+B backgrounding for foreground commands
fix(egress): block proxy-bypass environment assignments
fix(v1.2.0): reject HTTP 200 error envelopes from providers
docs: document security reporting and license
chore(ci): cache Go modules
```

- Write imperative, specific subjects (`fix(scope): ...`, not `fixed stuff`).
- Keep each commit buildable and focused; separate refactors from behavior changes where practical.
- Explain **why** in the body when the change is non-obvious, especially for safety/security fixes. Reference issues (`Fixes #123`) or advisories when relevant.
- Do not include generated binaries, `dist/`, `web-ui/dist/`, `web-ui/node_modules/`, coverage files, or local engagement data.

## Releases

Releases are tagged `vX.Y.Z`. Release automation builds the cross-platform binaries and Web UI bundle, generates `checksums.txt`, publishes the GitHub release and npm package, and renders the Homebrew formula with `scripts/render-brew-formula.sh`. Do not hand-edit versions in `npm/package.json` or release artifacts in feature PRs; release automation derives them from the release version. Version bumps and release notes are prepared by maintainers.

## Questions

For usage and setup questions, open an issue using the appropriate template. For security reports, use [GitHub private vulnerability reporting](https://github.com/expiol/pwnterm/security/advisories/new) as described in [SECURITY.md](SECURITY.md).
