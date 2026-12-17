# Local `/remote` Web UI Development

## Source of truth

- PwnTerm CLI + web UI source: the `expiol/pwnterm` repository.
- Web UI: `web-ui/` (React 19 + Vite + TypeScript).
- Build output: `web-ui/dist/`.
- `expiol/pwnterm-web` is the **marketing website / `pwnterm.sh`**, not the
  local `/remote` workspace.

## Build and run locally

```bash
cd /path/to/pwnterm
npm --prefix web-ui ci
npm --prefix web-ui run build       # or: make web-ui
go build -o pwnterm ./cmd/pwnterm
PWNTERM_WEB_DIR="$PWD/web-ui/dist" ./pwnterm
```

Then use the CLI's `/remote local` command (or ask the agent in natural
language) to launch the workspace. The same UI is used for the local `/remote`
server and the optional Cloud Hub.

## How the runtime resolves the bundle

1. `PWNTERM_WEB_DIR` when set (local dev / air-gapped override).
2. `~/.pwnterm/web/<version>/index.html` for the running PwnTerm version.
3. `~/.pwnterm/web/current/index.html` as a fallback.
4. Otherwise `EnsureWebBundle` downloads `pwnterm-web-ui.tar.gz` and
   `checksums.txt` from the matching GitHub release and verifies SHA-256.

Consequence: a newly built local source tree is **not** automatically picked up
by an already-running version unless you rebuild/reinstall the binary and its
version-specific bundle, or point `PWNTERM_WEB_DIR` at `web-ui/dist`.

## Packaging the bundle

The release artifact is a tar.gz of the built `dist/` directory:

```bash
COPYFILE_DISABLE=1 tar -czf pwnterm-web-ui.tar.gz -C web-ui/dist .
```

`make dist` runs the web build, cross-compiles the CLI binaries, creates this
bundle and writes `dist/checksums.txt`. The GitHub release workflow does the
same on a `v*` tag.

## Common mistakes

- Editing `~/projects/pwnterm-web/public` (the website) when the task is the
  local `/remote` UI.
- Rebuilding a web bundle but running a binary whose `~/.pwnterm/web/<version>`
  cache still has the old index; use `PWNTERM_WEB_DIR` for local testing.
- Changing `web-ui/src` without running `npm --prefix web-ui run build`; the
  Go binary serves the built `dist/`, not source.
- Treating a rebuild request as a runtime `configure_runtime` request.
