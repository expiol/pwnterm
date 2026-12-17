# `/remote` Workspace & `pwnterm hub` Cloud Control Plane

All `/remote` and Cloud Hub actions are driven directly through `configure_runtime` (or interactively via `/remote` if the operator prefers a terminal menu).

## Architecture Overview

- **Zero bloat by default**: Normal `pwnterm` CLI startup opens **0 listening ports** and ships zero embedded React bundle bloat.
- **On-demand Web Workspace (`pwnterm-web-ui.tar.gz`)**: On the first `/remote` (or `pwnterm hub`) launch, PwnTerm lazily downloads `pwnterm-web-ui.tar.gz` from the matching GitHub Release, verifies its **SHA-256** against `checksums.txt`, and caches it under `~/.pwnterm/web/<version>/` (falling back to the minimal embedded offline viewer if air-gapped).
- **Security-native workspace (not a generic Git-diff coding UI)**:
  1. **`PWN-N` 7-Column Kanban**: `backlog` · `todo` · `in_progress` · `in_review` · `blocked` · `done` · `cancelled`, with parent/sub-issues and milestone timeline comments.
  2. **Assets & Attack Surface**: live inventory of discovered hosts, ports, URLs, APIs, tech fingerprints, and untested targets.
  3. **Findings & Evidence Vault**: verified vulnerabilities with side-by-side raw HTTP Request/Response pairs, multi-role BOLA replay proof, SHA-256 evidence records, cold scanner artifact slices, and `.zip` evidence bundle download.
  4. **Live CLI & Runtimes**: bidirectional live terminal transcript streaming — send prompts, queue mid-turn steering instructions, interrupt runs, and approve `[y/N/a]` tool permission prompts remotely.

## Actions via `configure_runtime`

### 1. Inspect Current Remote & Hub Status
```json
{ "remote_action": "status" }
```

### 2. Open Local Browser Workspace (Loopback Only)
Starts or reuses `127.0.0.1:8787` (lazily fetching `~/.pwnterm/web/` if needed) and opens the browser with a one-time `#t=<token>` URL fragment that exchanges into an `HttpOnly; SameSite=Strict` session cookie and erases itself from browser history:
```json
{ "remote_action": "local" }
```

### 3. Pair Phone / Tablet over LAN or Tailscale (TLS 1.3 + QR)
Binds `0.0.0.0:8787` with an auto-generated ECDSA P-256 **TLS 1.3** certificate, prints the pairing link and terminal QR code:
```json
{ "remote_action": "qr" }
```

### 4. Connect This CLI as a Runtime to an Existing `pwnterm hub`
Establishes an outbound **TLS 1.3 Reverse WebSocket** (`/api/v1/runtime/ws`) using a revocable `pwn_rt_...` token. No inbound ports are opened on the operator's machine. Syncs `PWN-N` issues, comments, assets, findings, evidence, hypotheses, and redacted traffic to the Hub and enables remote live CLI steering/approval:
```json
{
  "remote_action": "connect",
  "hub_url": "https://hub.example.com:8787",
  "hub_runtime_token": "pwn_rt_...",
  "hub_tls_fingerprint": "optional-64-hex-sha256-leaf-cert-pin-for-self-signed-ip",
  "runtime_name": "macbook-pro"
}
```
- Always pass `hub_tls_fingerprint` when connecting to a self-signed IP/host so TLS 1.3 verifies the leaf certificate via constant-time SHA-256 pinning on every handshake.
- Set `"hub_save": true` only if the operator wants this CLI to auto-reconnect on future launches.

### 5. Natural-Language Cloud VPS Auto-Deploy (`remote_action="deploy"`)
When the operator gives you their cloud server SSH info (e.g. *"帮我部署到 root@203.0.113.10 并连上"*), deploy `pwnterm hub` end-to-end in one call:
```json
{
  "remote_action": "deploy",
  "cloud_ssh_host": "root@203.0.113.10",
  "cloud_ssh_port": 22,
  "cloud_ssh_key_path": "~/.ssh/id_ed25519",
  "cloud_listen_addr": "0.0.0.0:8787",
  "cloud_public_url": "https://203.0.113.10:8787",
  "cloud_admin_user": "admin",
  "runtime_name": "local-operator"
}
```
What `deploy` performs automatically over batch-mode SSH (`BatchMode=yes`, key auth):
1. Detects remote Linux architecture (`amd64` / `arm64`) and installs `pwnterm` + the verified Web Workspace bundle onto the VPS.
2. Generates a TLS 1.3 certificate (`~/.pwnterm-hub/tls/`) and reads its exact SHA-256 leaf fingerprint.
3. Initializes the PBKDF2-HMAC-SHA256 admin user (`cloud_admin_user`, generating a strong random password if `cloud_admin_pass` is omitted) and mints a dedicated `pwn_rt_...` runtime token.
4. Installs and starts `systemd` service `pwnterm-hub.service`.
5. Connects this local CLI to the new Cloud Hub immediately with SHA-256 TLS fingerprint pinning.

**Important**: If the VPS requires an SSH password instead of an SSH key, batch SSH will fail cleanly — ask the operator either to use SSH key auth (`ssh-copy-id`) or run the standalone command on their server:
```bash
curl -fsSL https://pwnterm.sh/install.sh | sh
pwnterm hub --listen 0.0.0.0:8787 --admin-user admin --admin-pass '<strong-password>'
```
Then log into the web UI -> **Live CLI & Runtimes** -> mint a `pwn_rt_...` token and tell PwnTerm to connect.

### 6. Disconnect or Stop
- Unlink from Cloud Hub: `{ "remote_action": "disconnect" }` (add `"hub_save": true` to also clear saved hub config).
- Stop local/QR `/remote` listener and return to zero-port pure CLI mode: `{ "remote_action": "stop" }`.
