# PwnTerm Release Checklist

## Version bump locations

- `internal/constants/product.go` — `Version` (single source of truth for the
  CLI; release builds may also pass `-X main.version=...`).
- `npm/package.json` — npm package version.
- `web-ui/package.json` — Web UI package version.
- `web-ui/package-lock.json` — the root `version` and `packages[""].version`
  fields (keep them in sync).

## Pre-release checks

```bash
gofmt -l internal cmd
go vet ./cmd/... ./internal/...
go test ./internal/... -count=1
go test ./cmd/pwnterm -run 'TestCLIEndToEndSubAgentDelegationAndPlanMode' -count=1
make eval
npm --prefix web-ui run build
```

Run TUI/PTY tests in a real terminal when possible; some headless sandboxes do
not implement a usable PTY. Also update docs/skills when behavior or
troubleshooting steps change.

## Tag and publish

```bash
git add -A
git commit -m "feat: <summary> (vX.Y.Z)"
git tag vX.Y.Z
git push origin main
git push origin vX.Y.Z
```

Pushing the `v*` tag runs `.github/workflows/release.yml`, which:

1. runs the Go test suite in a pre-release gate;
2. cross-compiles `pwnterm-{darwin,linux,{amd64,arm64},windows-amd64}`;
3. builds and packages `pwnterm-web-ui.tar.gz` from `web-ui/dist`;
4. verifies/creates `checksums.txt` and the GitHub release;
5. publishes the npm package when `NPM_TOKEN` is configured;
6. updates `expiol/homebrew-tap` when `HOMEBREW_TAP_TOKEN` is configured.

If a secret is missing the workflow logs a warning and skips that step. In that
case publish the affected channel manually (for Homebrew, render the formula
with `scripts/render-brew-formula.sh` and push it to `expiol/homebrew-tap`).

## Post-release verification

- Confirm the GitHub release exists with binaries, `checksums.txt`, and
  `pwnterm-web-ui.tar.gz`.
- Check `npm view pwnterm dist-tags` when npm publishing was enabled.
- Check the Homebrew formula version if the tap secret is configured.
- Re-read release notes for the user-facing behavior changes (for example a
  changed default) and mention them in the handoff.
