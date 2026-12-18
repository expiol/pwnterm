# `/remote` Workspace & `pwnterm hub` Cloud Control Plane

Drive `/remote` and Cloud Hub operations through `configure_runtime` (`remote_action`) or interactively with `/remote`.

## Architecture Overview

- **Zero listeners by default**: normal `pwnterm` CLI startup opens no HTTP/WebSocket port and embeds no React bundle.
- **On-demand Web Workspace (`pwnterm-web-ui.tar.gz`)**: the first `/remote` or `pwnterm hub` launch checks `PWNTERM_WEB_DIR`, then `~/.pwnterm/web/<version>/index.html`, then `~/.pwnterm/web/current/index.html`. If no verified bundle is cached, PwnTerm downloads `pwnterm-web-ui.tar.gz` and `checksums.txt` from the matching GitHub release and installs the bundle only when the SHA-256 matches. Verification is fail-closed (no silent fallback to another release); if the download or checksum fails, the daemon serves its minimal embedded fallback UI instead of installing an unverified bundle.
- **TLS 1.3 certificates**: auto-generated ECDSA P-256 certificates persist under `<PWNTERM_HOME>/tls/` as `daemon.crt` / `daemon.key` (mode 0600; default `~/.pwnterm/tls/`). The deploy script sets `PWNTERM_HOME=/var/lib/pwnterm`, so a deployed Hub uses `/var/lib/pwnterm/tls/`.
- **Security-native workspace**:
  1. **PWN-N Board**: `backlog` · `todo` · `in_progress` · `in_review` · `blocked` · `done` · `cancelled`, with parent/sub-issues and milestone timeline comments.
  2. **Assets & Attack Surface**: discovered hosts, ports, URLs, APIs, tech fingerprints and untested targets.
  3. **Findings & Evidence Vault**: findings with raw HTTP evidence, multi-role BOLA replay proof, SHA-256 records and an issue-drawer `.zip` evidence-bundle download.
  4. **Live CLI**: bidirectional transcript streaming, prompt/steer controls, interrupts, remote tool approvals and revocable runtime-token minting.
- **Hub mode**: `pwnterm hub` serves the same workspace with persistent Hub-side PWN-N data, admin password login (PBKDF2-SHA256), admin/master token auth, and an outbound reverse-WebSocket Runtime bridge.

## Optional update detection (non-forced)

The `/remote` workspace checks whether a newer PwnTerm release exists and shows a small, dismissible "Update vX" chip in the top bar. It is strictly informational: clicking opens the GitHub release, and PwnTerm **never downloads, installs or forces an update** from `/remote`. Dismissing a version stores it in browser `localStorage`; a later release shows the chip again.

- The server exposes `GET /api/v1/update` (workspace-session authenticated). It returns `currentVersion`, `latestVersion`, `updateAvailable`, `url`, `checkedAt`, `fromCache`, `disabled` and an optional `error`.
- It reuses the CLI's `~/.pwnterm/update-check.json` cache, has a 1.5s network timeout and a 5-minute in-memory cache, and is best-effort (offline/error responses simply hide the chip).
- Disable it with `PWNTERM_NO_UPDATE_CHECK=1` or `PWNTERM_UPDATE_CHECK=0` (the same switches as the CLI update notice). `PWNTERM_UPDATE_CHECK_URL` overrides the release API for mirrors/tests.
- Works for both local/QR `/remote` and `pwnterm hub`; the embedded fallback UI shows the same chip.

## Actions via `configure_runtime`

`remote_action` accepts: `status` | `local` | `qr` | `connect` | `disconnect` | `deploy` | `download_ui` | `stop`. Setting `remote_action` implies `action="remote"`. If `remote_action` is omitted, `cloud_ssh_host` implies `deploy`, `remote_hub_url` implies `connect`, and otherwise `status` is used. `connect`, `qr` and `deploy` require operator confirmation.

### 1. Inspect Remote & Hub Status

Shows the local `/remote` companion listener, one-click link state, active TLS fingerprint, Hub bridge connection state and any reconnect error:

```json
{ "remote_action": "status" }
```

Equivalent to `/remote status` (also `/remote` with no arguments).

### 2. Open Local Browser Workspace (Loopback Only)

Starts or reuses a loopback workspace on `127.0.0.1:8787` (falling back to a free loopback port if 8787 is occupied) and opens the browser with a `#t=<session-token>` URL fragment:

```json
{ "remote_action": "local" }
```

- The Web UI immediately exchanges the fragment token at `/api/v1/auth/login` for an `HttpOnly` session cookie, then removes the fragment from browser history with `history.replaceState`.
- The session cookie is `Secure` on TLS listeners; `SameSite=Strict` by default and `SameSite=None` only for allowlisted split-frontend CORS origins over TLS.
- The loopback listener uses plain HTTP; keep it on loopback only.

### 3. Pair Phone / Tablet over LAN or Tailscale (TLS 1.3 + QR)

Binds the listener on `0.0.0.0:8787` with an auto-generated ECDSA P-256 **TLS 1.3** certificate stored under `<PWNTERM_HOME>/tls/` (default `~/.pwnterm/tls/`; `daemon.crt` / `daemon.key`, mode 0600):

```json
{ "remote_action": "qr" }
```

- Prints the pairing link (with `#t=<session-token>`) and a terminal QR code; prefers a Tailscale `100.64.0.0/10` address, then a private LAN address.
- The TLS 1.3 leaf certificate SHA-256 fingerprint is printed for verification; the browser or phone accepts the self-signed certificate prompt once.
- `/remote show-qr` reprints the QR, `/remote copy` copies the pairing link, `/remote open` opens it locally, and `/remote stop` closes the port.

### 4. Connect This CLI as a Runtime to an Existing `pwnterm hub`

Uses an outbound **TLS 1.3 Reverse WebSocket** to `/api/v1/runtime/ws`; no inbound port is opened on the operator's machine. The bridge streams live CLI transcript/status events, forwards Hub prompts/steers/interrupts/approvals, and syncs PWN-N issues, comments, assets, findings, evidence, hypotheses and redacted traffic:

```json
{
  "remote_action": "connect",
  "remote_hub_url": "https://hub.example.com:8787",
  "remote_hub_token": "pwn_rt_...",
  "remote_hub_pin": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  "remote_runtime_id": "rt_..."
}
```

- **`remote_hub_token`**: prefer a Hub-minted, revocable `pwn_rt_...` runtime token (bound to one runtime ID). Manual connect also accepts the Hub master/admin token (`ap_...`), but that token is not scoped to a runtime and should normally stay server-side.
- **`remote_runtime_id`**: the runtime ID printed by the Hub connect command. Hub-minted tokens are pre-bound to that ID and its connect command includes `--runtime-id <rt_...>`; pass the same value here (without it the CLI would claim its hostname-derived local ID and the Hub would reject the mismatched identity). Legacy unbound `pwn_rt_...` tokens bind to the first runtime ID that uses them and cannot switch afterwards. One runtime ID can have only one active token.
- **`remote_hub_pin`**: optional 64-hex SHA-256 fingerprint of the Hub leaf certificate. When set, TLS 1.3 is enforced and the leaf certificate is checked against the pin on every handshake. Use it for self-signed IPs; omit it when the Hub uses a publicly trusted certificate. An optional `sha256:` prefix and colon separators are tolerated. Read the fingerprint from `/api/v1/health` (`fingerprint`), the Hub startup log, `/remote status`, or the deploy output.
- **Revocation**: `DELETE /api/v1/runtimes/tokens/<token-id>` revokes a runtime token and immediately closes its active WebSocket. The Live CLI / Runtimes area of the Hub Web UI lists minted tokens (prefix and active/revoked status) and mints new ones via `POST /api/v1/runtimes/tokens`; token revocation itself is an admin API call. `pwnterm hub --mint-runtime-token <name>` mints one at startup.
- The bridge reconnects with backoff while the CLI process stays alive; connection state is session-only and is not restored on a later CLI launch.

### 5. Natural-Language Cloud VPS Auto-Deploy (`remote_action="deploy"`)

When the operator provides SSH access to a Linux VPS (for example *"帮我部署到 root@203.0.113.10 并连上"*), provision `pwnterm hub` end-to-end:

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

Inputs and validation:

- `cloud_ssh_host` is required (`user@host` or `host`); a leading `-` and whitespace/shell metacharacters are rejected. `cloud_ssh_port` defaults to 22 and `cloud_listen_port` to 8787 (both 1–65535).
- `cloud_admin_user` defaults to `admin` and is lowercased; only `[a-z0-9_-]` is allowed. `cloud_admin_pass` is optional; when set it must be 8–128 characters from `[A-Za-z0-9_.@+=:,/-]`, and when omitted a strong password is generated.
- `cloud_domain` is optional and must be a hostname or IP without a port; when omitted the SSH host (without `user@`) is used. It sets the public URL hostname only: the deployed Hub still runs with `--tls-auto` (self-signed ECDSA P-256 TLS 1.3), so no ACME/Let's Encrypt certificate is issued.
- `cloud_ssh_key` is optional; a leading `~/` is expanded to the local home directory and passed to SSH as `-i`.

Remote provisioning behavior:

- SSH is invoked as `ssh -p <port> -o ConnectTimeout=15 -o StrictHostKeyChecking=accept-new [-i <key>] <target> "bash -s"` with the provisioning script on stdin (never in argv or a temp file). Key-based auth is recommended; for a password-only VPS run the standalone install commands below instead.
- The script pins the release to the local binary's version (fallback `constants.Version`; must be `x.y.z`), downloads `pwnterm-linux-amd64` or `pwnterm-linux-arm64` plus `pwnterm-web-ui.tar.gz` from `releases/download/v<version>`, and verifies both against that release's `checksums.txt` before installing.
- Installs `/usr/local/bin/pwnterm` (0755), `/var/lib/pwnterm` and `/etc/pwnterm` (0700), the Web bundle at `/var/lib/pwnterm/web/current` with `bundle-meta.json` (0600), and `/etc/pwnterm/hub.env` (0600). The systemd unit `pwnterm-hub.service` uses `UMask=0077`, loads `hub.env`, and runs `pwnterm hub --listen 0.0.0.0:<port> --tls-auto --public-url <public-url>`. Workspace databases (`platform.db*`, `usage.db*`) are forced to mode 0600 before and after Hub startup.
- **Master token stays on the VPS**: the script generates a 256-bit master token (`ap_...` from `/dev/urandom`), appends it to `/etc/pwnterm/hub.env` as `PWNTERM_DAEMON_TOKEN`, and never prints it or sends it to the local CLI.
- After starting `pwnterm-hub.service`, the script polls `https://127.0.0.1:<port>/api/v1/health` for up to 30 attempts. If the Hub never becomes healthy, it prints `systemctl status` / `journalctl` diagnostics and exits non-zero, failing the deployment.
- The script then mints a revocable runtime token through the Hub admin API (`POST https://127.0.0.1:<port>/api/v1/runtimes/tokens` with `Authorization: Bearer <master token>` read from `hub.env`, body `{"name":"<sanitized local CLI hostname>"}`). The Hub returns HTTP 201 with a pre-bound `pwn_rt_...` token and `runtimeId`; the script prints only the `PWNTERM_RUNTIME_ID=...` and `PWNTERM_RUNTIME_TOKEN=...` marker lines for the local CLI.
- The local CLI validates that the returned credential matches `pwn_rt_<32-128 hex>` (an `ap_...` master token is rejected), requires the minted runtime ID and a valid health-reported 64-hex TLS fingerprint, and auto-connects with that runtime token and pin. Any health, mint or parsing failure **hard-fails auto-connect**; there is no silent fallback to the master token.
- Deploy output prints: `Admin Login: <user> / <password>` (a generated password appears only in this output), `Workspace URL: <public-url>/` (sign in with the admin credentials), the TLS 1.3 SHA-256 fingerprint, a `Runtime Token` line noting the revocable `pwn_rt_…` token is bound to the returned runtime ID, a `Master Token` line noting it was generated on the VPS and stored only in `/etc/pwnterm/hub.env` (0600), and the runtime bridge result. The recorded recent link uses the clean workspace URL.
- **No admin auto-login URL is printed or stored.** Open the workspace URL and sign in with the admin credentials. The master token is not present in any URL fragment, browser history, CLI config or deploy output.
- To rotate the master token, redeploy or edit `/etc/pwnterm/hub.env` and restart `pwnterm-hub.service`. To revoke the auto-connected runtime, call `DELETE /api/v1/runtimes/tokens/<token-id>`; the active bridge is disconnected.

If the VPS only accepts password SSH, or you prefer a manual install, run on the server:

```bash
curl -fsSL https://pwnterm.sh/install.sh | sh
pwnterm hub --listen 0.0.0.0:8787 --admin-user admin --admin-pass '<strong-password>'
```

Then open the workspace URL, sign in, and either:

- open the **Live CLI** view or the **Runtimes** sidebar section, choose **Connect CLI** / **Connect a machine**, enter a runtime name and click **Generate** to mint a `pwn_rt_...` token and copy the ready-to-run `/remote connect ... --runtime-id ... --pin ...` command; or
- start the Hub with `pwnterm hub ... --mint-runtime-token <name>` to print a fresh connect command at startup; or
- call `POST /api/v1/runtimes/tokens` with the master token or an authenticated admin session.

### 6. Pre-download the Web Bundle

Downloads and verifies the Web Workspace bundle without starting a listener (uses the running version; `PWNTERM_WEB_DIR` and `PWNTERM_WEB_BUNDLE_BASE_URL` override the cache path and release base URL):

```json
{ "remote_action": "download_ui" }
```

### 7. Disconnect from Cloud Hub

Stops the reverse-WebSocket bridge and closes the active connection:

```json
{ "remote_action": "disconnect" }
```

The bridge keeps Hub connection credentials in memory and writes nothing to `~/.pwnterm/config.json`, so there are no saved hub credentials to clear; a new CLI process starts disconnected. (As with other interactive input, a `/remote connect ...` command typed into the TUI is recorded in `~/.pwnterm/prompt-history.jsonl` (mode 0600) with `pwn_rt_...`/`ap_...` tokens redacted; prefer the token-masking `/remote connect-prompt` or natural-language connect, and avoid pasting plaintext tokens into a prompt.)

### 8. Stop the Local/QR Listener

Closes the local `/remote` or QR listening socket and returns to zero-port pure-CLI mode:

```json
{ "remote_action": "stop" }
```

This does not stop a separately connected Cloud Hub bridge; use `disconnect` for that.

## Multi-Node Fleet Management (`action="fleet"`)

When the operator wants to control multiple machines (reconnaissance hosts, verification workers, internal network gateways/relays, or callback listeners) from one Coordinator session or `/remote` console, use `node_action`:

### 1. List Enrolled Fleet Nodes

```json
{
  "action": "fleet",
  "node_action": "list"
}
```

### 2. Enroll a Remote Machine over SSH (`pwnterm drone --stdio`, Zero Open Ports)

```json
{
  "action": "fleet",
  "node_action": "add_ssh",
  "node_target": "root@198.51.100.12",
  "node_name": "recon-vps",
  "node_role": "recon",
  "node_ssh_port": 22,
  "node_ssh_key": "~/.ssh/id_ed25519",
  "node_ephemeral": false
}
```

### 3. Pin a Default Relay / Gateway Node (`via`)

```json
{
  "action": "fleet",
  "node_action": "set_relay",
  "node_target": "verify-01",
  "node_via": "dmz-relay"
}
```

### 4. Mint a Pairing Token or Remove / Revoke a Node

```json
{
  "action": "fleet",
  "node_action": "mint_token",
  "node_name": "oob-listener",
  "node_role": "oob"
}
```

```json
{
  "action": "fleet",
  "node_action": "remove",
  "node_target": "recon-vps"
}
```

## Token Roles & Authentication

- **Master/admin token (`ap_...`)**: supplied via `--token` / `PWNTERM_DAEMON_TOKEN`, or generated on the Hub host when no token and no admin user exist (printed once at startup). It authenticates Hub admin APIs and can be used for manual runtime connects. Keep it server-side; the one-click deploy keeps it only in `/etc/pwnterm/hub.env`.
- **Runtime token (`pwn_rt_<hex>`)**: Hub-minted, revocable, stored only as a SHA-256 hash in Hub SQLite, and pre-bound to one runtime ID. Plaintext is shown once when minted. Use it for CLI runtime connections and pass the matching runtime ID. Revoking it (`DELETE /api/v1/runtimes/tokens/<id>`) closes its active WebSocket.
- **Admin password login**: `pwnterm hub --admin-user <user> --admin-pass <password>` (or `PWNTERM_HUB_ADMIN_USER` / `PWNTERM_HUB_ADMIN_PASS`; password must be at least 8 characters) creates a PBKDF2-SHA256 admin user for Web UI login.

## CLI Reference

`/remote` (alias `/web`) actions:

- `/remote` or `/remote status` — local companion and Hub bridge status.
- `/remote local` — open the loopback browser workspace.
- `/remote qr` — start the TLS 1.3 QR pairing listener; `/remote show-qr`, `/remote copy`, `/remote open` reuse it.
- `/remote connect <https://hub-host:port> <token> [--runtime-id <rt_...>] [--pin <sha256>]` — connect this CLI as a Runtime (`--fingerprint` is accepted as an alias for `--pin`). `/remote connect-prompt` collects the URL, token (masked input), optional runtime ID and optional pin interactively.
- `/remote disconnect` — stop the bridge.
- `/remote download-ui` — verify/cache the Web bundle.
- `/remote stop` — close the local/QR listener.
- `/remote start [addr] [--tls] [--allow-cidr=...] [--cors-origin=...]` — legacy explicit listener start (also available as `/web start`); non-loopback addresses force TLS.

`pwnterm hub` flags: `--listen` (default `0.0.0.0:8787`), `--token` (master access token; env `PWNTERM_DAEMON_TOKEN`), `--admin-user`, `--admin-pass`, `--public-url` (advertised in connect commands), `--tls-auto` (default true), `--tls-cert` / `--tls-key`, `--allow-cidr`, `--cors-origin`, and `--mint-runtime-token <name>`.
