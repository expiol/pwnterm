# `/remote` Workspace & `pwnterm hub` Cloud Control Plane

All `/remote` and Cloud Hub actions are driven through `configure_runtime` (or interactively via `/remote`).

## Architecture Overview

- **Zero bloat by default**: Normal `pwnterm` CLI startup opens **0 listening ports** and embeds no React bundle.
- **On-demand Web Workspace (`pwnterm-web-ui.tar.gz`)**: The first `/remote` (or `pwnterm hub`) launch lazily downloads the bundle from the matching GitHub Release, verifies its **SHA-256** against `checksums.txt`, and caches it under `~/.pwnterm/web/<version>/` (falling back to the minimal embedded offline viewer if air-gapped).
- **Security-native workspace**:
  1. **PWN-N Board**: `backlog` · `todo` · `in_progress` · `in_review` · `blocked` · `done` · `cancelled`, with parent/sub-issues and milestone comments.
  2. **Assets & Attack Surface**: discovered hosts, ports, URLs, APIs, tech fingerprints, and untested targets.
  3. **Findings & Evidence Vault**: verified vulnerabilities with raw HTTP evidence, multi-role BOLA proof, SHA-256 records and `.zip` evidence bundles.
  4. **Live CLI & Runtimes**: bidirectional transcript streaming, prompt/steer controls, interrupts and remote tool approvals.

## Optional update detection (non-forced)

The `/remote` workspace checks whether a newer PwnTerm release exists and shows a small, dismissible "Update vX" chip in the top bar. It is strictly informational: clicking opens the GitHub release, and PwnTerm **never downloads, installs or forces an update** from `/remote`. Dismissing a version stores it in browser `localStorage`; a later release shows the chip again.

- The server exposes `GET /api/v1/update` (workspace-session authenticated). It returns `currentVersion`, `latestVersion`, `updateAvailable`, `url`, `checkedAt`, `fromCache`, `disabled` and an optional `error`.
- It reuses the CLI's `~/.pwnterm/update-check.json` cache, has a 1.5s network timeout and a 5-minute in-memory cache, and is best-effort (offline/error responses simply hide the chip).
- Disable it with `PWNTERM_NO_UPDATE_CHECK=1` or `PWNTERM_UPDATE_CHECK=0` (the same switches as the CLI update notice). `PWNTERM_UPDATE_CHECK_URL` overrides the release API for mirrors/tests.
- Works for both local/QR `/remote` and `pwnterm hub`; the embedded offline fallback UI shows the same chip.

## Actions via `configure_runtime`

### 1. Inspect Remote & Hub Status
```json
{ "remote_action": "status" }
```

### 2. Open Local Browser Workspace (Loopback Only)
Starts or reuses a loopback workspace, opens the browser with a one-time `#t=<token>` URL fragment, and exchanges it for an `HttpOnly; SameSite=Strict` session cookie:
```json
{ "remote_action": "local" }
```

### 3. Pair Phone / Tablet over LAN or Tailscale (TLS 1.3 + QR)
Binds the workspace listener with an auto-generated ECDSA P-256 **TLS 1.3** certificate and prints the pairing link and terminal QR:
```json
{ "remote_action": "qr" }
```

### 4. Connect This CLI as a Runtime to an Existing `pwnterm hub`
Uses an outbound **TLS 1.3 Reverse WebSocket** (`/api/v1/runtime/ws`) and a revocable `pwn_rt_...` token. Syncs PWN-N issues, comments, assets, findings, evidence, hypotheses and redacted traffic to the Hub, and enables remote live CLI steering/approval:
```json
{
  "remote_action": "connect",
  "remote_hub_url": "https://hub.example.com:8787",
  "remote_hub_token": "pwn_rt_...",
  "remote_hub_pin": "optional-64-hex-sha256-leaf-cert-pin-for-self-signed-ip",
  "remote_runtime_id": "rt_..."
}
```
- **Runtime identity binding**: Hub-issued tokens are pre-bound to a runtime ID. The Hub's runtime-token command includes `--runtime-id rt_...`; pass that value in `remote_runtime_id` (the interactive `/remote connect` parser also accepts `--runtime-id`). Legacy unbound tokens are bound on first accepted use. A token cannot switch runtime IDs afterward, and a runtime ID can have only one active token. Revoking a token also closes its active WebSocket.
- Always pass `remote_hub_pin` when connecting to a self-signed IP/host; TLS 1.3 verifies the leaf certificate via SHA-256 pinning on every handshake.
- Mint dedicated `pwn_rt_...` tokens under **Live CLI & Runtimes** for least-privilege runtime connections.

### 5. Natural-Language Cloud VPS Auto-Deploy (`remote_action="deploy"`)
When the operator gives cloud server SSH info (e.g. *"帮我部署到 root@203.0.113.10 并连上"*), deploy `pwnterm hub` end-to-end:
```json
{
  "remote_action": "deploy",
  "cloud_ssh_host": "root@203.0.113.10",
  "cloud_ssh_port": 22,
  "cloud_ssh_key": "~/.ssh/id_ed25519",
  "cloud_listen_port": 8787,
  "cloud_domain": "hub.example.com",
  "cloud_admin_user": "admin",
  "cloud_admin_pass": "optional-strong-password"
}
```
- If `cloud_domain` is omitted, the deployment uses the SSH host as the public host. `cloud_admin_pass` must be 8–128 characters from `[A-Za-z0-9_.@+=:,/-]`; if omitted, a strong password is generated.
- The script pins the release to the local binary's version (falling back to `constants.Version`), downloads `pwnterm-linux-{amd64,arm64}` and `pwnterm-web-ui.tar.gz` from `releases/download/v<version>`, and verifies both against that release's `checksums.txt` before installing.
- Installs `/usr/local/bin/pwnterm`, `/var/lib/pwnterm`, and `/etc/pwnterm/hub.env` (0600) with a systemd unit using `UMask=0077`, then starts `pwnterm-hub.service` with `--tls-auto` and verifies `/api/v1/health`.
- Auto-connect uses the deployment's master connect token and records the one-click admin URL. For ongoing least-privilege connections, mint a dedicated `pwn_rt_...` token from **Live CLI & Runtimes** instead.
- Batch SSH requires key auth (`BatchMode` is not used). If the VPS only accepts a password, ask the operator to use SSH key auth or run the standalone command on the server:
```bash
curl -fsSL https://pwnterm.sh/install.sh | sh
pwnterm hub --listen 0.0.0.0:8787 --admin-user admin --admin-pass '<strong-password>'
```
Then open the web UI → **Live CLI & Runtimes** and mint a `pwn_rt_...` token.

### 6. Disconnect or Stop
- Unlink from Cloud Hub: `{ "remote_action": "disconnect" }`; the bridge stops; no saved hub credentials are cleared because none are persisted.
- Stop local/QR `/remote` listener and return to zero-port pure CLI mode: `{ "remote_action": "stop" }`.
