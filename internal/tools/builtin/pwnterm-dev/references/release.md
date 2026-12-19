# PwnTerm Release Checklist

## Version bump locations

- `internal/constants/product.go` — `Version` (single source of truth for the
  CLI and runtime features such as cloud deploy/update checks; release builds
  also pass `-X main.version=...`).
- `npm/package.json` — npm package version.
- `web-ui/package.json` — Web UI package version.
- `web-ui/package-lock.json` — the root `version` and `packages[""].version`
  fields (keep them in sync).

All four version locations must equal the release version: the CI version-check
job and the release workflow's `resolve` job fail when they diverge from
`internal/constants/product.go`.

## Pre-release checks

```bash
gofmt -l internal cmd
go vet ./cmd/... ./internal/...
go test ./cmd/... ./internal/... -count=1
go test ./cmd/pwnterm -run 'TestCLIEndToEndSubAgentDelegationAndPlanMode' -count=1
make eval
npm --prefix web-ui ci
npm --prefix web-ui run typecheck
npm --prefix web-ui test
npm --prefix web-ui run build
```

Run TUI/PTY tests in a real terminal when possible; some headless sandboxes do
not implement a usable PTY. Also update builtin references when behavior or
troubleshooting steps change.

## Tag and publish

Tag-driven release (preferred):

```bash
git add -A
git commit -m "feat: <summary> (vX.Y.Z)"
git tag vX.Y.Z
git push origin main
git push origin vX.Y.Z
```

Manual release via `workflow_dispatch`:

- Provide an explicit `version` input (`x.y.z` or `vx.y.z`, stable SemVer only;
  branch names and prerelease/build suffixes are rejected). The resolved
  version must match `internal/constants/product.go`; if the `vX.Y.Z` tag
  already exists it must point at the dispatched commit, otherwise the workflow
  creates the tag at the dispatched commit.
- Optionally set `dry_run=true` to run the validation/build/checksum steps
  without creating a GitHub release or publishing npm/Homebrew; dry-run assets
  are uploaded as the `dry-run-release-assets` artifact.
- Releases are serialized per version (`cancel-in-progress: false`) and only
  the publish job has `contents: write`.

Tag pushes (`v*`) and `workflow_dispatch` both run `.github/workflows/release.yml`:

1. resolve and validate the version, tag and commit;
2. test gate — `gofmt`, `go vet`, `go test ./cmd/... ./internal/...`;
3. race gate — `go test ./cmd/... ./internal/... -race`;
4. lint gate — `golangci-lint`;
5. Web UI gate (Node 22) — `npm ci`, `typecheck`, `test`, `build`;
6. cross-compile `pwnterm-{darwin,linux,{amd64,arm64},windows-amd64}` with the
   resolved version;
7. build and package `pwnterm-web-ui.tar.gz` from `web-ui/dist`, generate
   `checksums.txt` and create/update the GitHub release;
8. publish the npm package when `NPM_TOKEN` is configured;
9. update `expiol/homebrew-tap` when `HOMEBREW_TAP_TOKEN` is configured.

If a secret is missing the workflow logs a warning and skips that step. In that
case publish the affected channel manually (for Homebrew, render the formula
with `scripts/render-brew-formula.sh "<version>" dist/checksums.txt` and push it
to `expiol/homebrew-tap`). A `dry_run` skips GitHub release creation and the
npm and Homebrew publishing jobs (the build and checksum steps still run).

## Post-release verification

- Confirm the GitHub release exists with binaries, `checksums.txt`, and
  `pwnterm-web-ui.tar.gz`.
- Check `npm view pwnterm dist-tags` when npm publishing was enabled.
- Check the Homebrew formula version if the tap secret is configured.
- Re-read release notes for the user-facing behavior changes (for example a
  changed default) and mention them in the handoff.
