# PwnTerm 2.1.0 Architecture — Multi-Node Distributed Control Plane

## 1. Overview & Goals

PwnTerm 2.1.0 extends `/remote` from a single-machine companion UI into a **single-pane multi-node control plane** for authorized security assessments across distributed infrastructure (external reconnaissance hosts, verification workers, internal network gateways/relays, and callback listeners).

Key design goals:
1. **Local-First Coordinator, Zero-Credential Edge Workers**:
   - The operator's `/remote` instance (`127.0.0.1:8787` by default, or `pwnterm hub` for shared team deployments) acts as the **Coordinator**, holding the LLM API credentials, the unified SQLite store, the World Graph, and Rules of Engagement (RoE) authority.
   - Remote machines run **`pwnterm drone`** — a stateless edge worker that stores **no LLM API keys, no prompts, and no persistent database**. Authentication uses revocable `pwn_rt_...` tokens passed in memory (`--token-stdin`) or over an authenticated SSH stdio pipe (`ssh user@host pwnterm drone --stdio`) with **zero open listening ports** on the remote host.
2. **One-Step SSH Node Enrollment**:
   - Operators can enroll machines via `pwnterm node add user@host`, natural-language `configure_runtime` (`action="fleet"`), or the Web UI **Fleet** modal.
   - The Coordinator connects over SSH, inspects remote `uname -s -m`, uploads a matching `pwnterm` binary if missing (supporting ephemeral `/tmp` execution), and supervises `pwnterm drone --stdio`.
3. **Multiplexed Stream Data Plane & Cross-Node Relay (`node` + `via`)**:
   - Extends `RuntimeFrame` with multiplexed stream frames (`stream_open`, `stream_data`, `stream_ack`, `stream_close`) with sliding-window backpressure, chunked CAS artifact uploads (`blob_begin`, `blob_chunk`, `blob_end`), and incremental entity delta sync (`sync_delta`).
   - Supports cross-node TCP/HTTP routing (`node="worker-a", via="relay-b"`): `RuntimeHub` splices streams between connected workers without requiring direct network reachability between `worker-a` and `relay-b`.
4. **Dual-End RoE Scope Enforcement (`roeHash` + `DialScoped`)**:
   - Both the Coordinator (before opening a remote command or stream) and the egress `drone` (via `egress.Gateway.DialScoped` verified against the active `roeHash`) independently enforce `ScopePolicy` (`Include`, `Exclude`, `AllowedPorts`, `AllowPrivateIPs`, rate limits), logging every cross-node relay hop to `relay_audit`.
5. **Unified Multi-Node Task & World Graph Provenance**:
   - Multiple nodes can collaborate on a single `PWN-N` engagement or run multiple `PWN-1..K` engagements in parallel.
   - Every discovered asset, HTTP traffic capture, finding, artifact, evidence record, and graph node records `runtime_id` and `via_runtime_id` provenance while merging into the shared task World Graph and verifiable Evidence Bundle v2.
6. **Single-Webpage Fleet Operations (`web-ui/`)**:
   - Dedicated **Fleet** view and sidebar cards displaying node roles (`recon`, `verify`, `relay`, `oob`), egress IP, reachable internal CIDRs, available CLI tools, active sessions/listeners, default relay toggle, and instant token revocation.
   - **Multi-Node Split-Pin Live CLI** (2–3 nodes side-by-side or unified fleet stream), `@node` composer autocomplete, and `@node` (`→ @relay`) provenance filters across Assets, Findings, Evidence, and HTTP Traffic views.

---

## 2. Topology & Transport Modes

```
Operator Browser (Single Web Console)
        │  HTTP + WebSocket (127.0.0.1:8787 or TLS Hub)
        ▼
┌───────────────────────────────────────────────────────────┐
│ Coordinator (/remote local or pwnterm hub)                │
│ - LLM Provider Engine & Prompt Context                    │
│ - Unified SQLite (Tasks, World Graph, CAS Blobs, Audit)   │
│ - RoE Authority (roe_versions + roeHash push)             │
│ - RuntimeHub Stream Multiplexer & SSHNodeManager          │
└───────┬─────────────────────────┬─────────────────────────┘
        │ ssh stdio (0 ports)     │ wss:// or ssh -R
        ▼                         ▼
┌────────────────────┐    ┌─────────────────────────────────┐
│ pwnterm drone      │    │ pwnterm drone (relay-dmz)       │
│ role: recon        │    │ role: relay                     │
│ 0 LLM keys / 0 DB  │    │ Local egress.Gateway.DialScoped │
└────────────────────┘    └───────────────┬─────────────────┘
                                          │ Scoped TCP/HTTP
                                          ▼
                                 Authorized Internal Scope
```

Supported worker transports:
- **`local`**: Embedded in-process CLI runtime on the Coordinator machine.
- **`ssh-stdio`**: Coordinator spawns `ssh <target> pwnterm drone --stdio`; JSON/stream frames flow over stdin/stdout with zero remote TCP listeners.
- **`ws` / `ssh-reverse`**: Worker dials `ws(s)://<coordinator>/api/v1/runtime/ws` using `Authorization: Bearer pwn_rt_...` (read via `--token-stdin`).

---

## 3. Data-Plane Protocol Extensions (`RuntimeFrame`)

On top of existing control frames (`hello`, `heartbeat`, `cli_event`, `command`, `ack`), 2.1.0 adds:

| Frame Type | Direction | Purpose |
| :--- | :--- | :--- |
| `sync_roe` | Coordinator → Drone | Pushes active `taskId`, `roeHash`, and serialized `ScopePolicy` to edge workers. |
| `stream_open` | Bidirectional | Opens logical `streamId` (`kind`: `tcp_relay`, `exec_stream`, `pty_stream`, `blob_upload`) carrying `taskId`, `target`, `viaRuntimeId`, and `roeHash`. |
| `stream_data` | Bidirectional | Carries base64 payload chunk (`seq`, `data`, `eof`) for `streamId`. |
| `stream_ack` | Bidirectional | Sliding-window flow control (`consumedBytes`, default 256 KiB window per stream). |
| `stream_close` | Bidirectional | Terminates `streamId` cleanly or with structured error (`roe_denied`, `dial_error`, `timeout`). |
| `sync_delta` | Drone → Coordinator | Incremental upsert of `Asset`, `Traffic`, `Artifact`, `Evidence`, or `SessionChunk` tagged with `runtime_id` and `via_runtime_id`. |

### Cross-Node Stream Splicing (`node="A", via="B"`)
1. When a tool executes on `node="A"` with `via="B"` (or local Coordinator dials `via="B"`):
   - For `http_request` / Go-native TCP dials: `A` opens `stream_open(kind="tcp_relay", viaRuntimeId="B", target="host:port", roeHash=H)` to Coordinator.
   - For external CLI processes in `Bash(node="A", via="B")`: Drone `A` starts an ephemeral `127.0.0.1:<ephemeral>` SOCKS5/HTTP tunnel listener for that command invocation, sets `ALL_PROXY`/`HTTP_PROXY`/`HTTPS_PROXY`, and forwards each outbound stream over `stream_open(kind="tcp_relay", viaRuntimeId="B")`!
2. Coordinator verifies `A` and `B` are online, checks `target` against the task's active `ScopePolicy` (`roeHash == H`), writes a `relay_audit` start record, and forwards `stream_open` to `B`.
3. Drone `B` verifies `roeHash == H` against its synced RoE table and dials `target` exclusively through `egress.Gateway.DialScoped(ctx, target, "tcp", target)`. Out-of-scope targets or DNS-rebinding private IPs (when `AllowPrivateIPs=false`) fail closed at `B` before any packet leaves `B`.

---

## 4. Schema Migration `version: 11`

Appended idempotently in `internal/platform/schema.go`:
1. **`runtimes` extensions**:
   - `role TEXT NOT NULL DEFAULT 'worker'` (`brain` | `recon` | `verify` | `relay` | `oob` | `worker`)
   - `tags_json TEXT NOT NULL DEFAULT '[]'`
   - `egress_ip TEXT NOT NULL DEFAULT ''`
   - `internal_cidrs_json TEXT NOT NULL DEFAULT '[]'`
   - `tools_json TEXT NOT NULL DEFAULT '[]'`
   - `transport TEXT NOT NULL DEFAULT 'ws'` (`local` | `ssh-stdio` | `ws`)
   - `ssh_target TEXT NOT NULL DEFAULT ''`
   - `default_via TEXT NOT NULL DEFAULT ''`
   - `active_sessions INTEGER NOT NULL DEFAULT 0`
   - `active_listeners INTEGER NOT NULL DEFAULT 0`
   - `latency_ms INTEGER NOT NULL DEFAULT 0`
2. **Multi-node provenance columns** (`runtime_id TEXT NOT NULL DEFAULT ''`, `via_runtime_id TEXT NOT NULL DEFAULT ''`):
   - Added to: `assets`, `findings`, `evidence`, `artifacts`, `traffic`, `graph_nodes`, `sessions`, `listeners`.
3. **`relay_audit` table**:
   - `id, task_id, src_runtime_id, via_runtime_id, target, roe_hash, outcome, reason, bytes_tx, bytes_rx, duration_ms, created_at`.

---

## 5. Agent Tooling & Coordinator Orchestration

1. **Node-Aware Core Primitives**:
   - `Bash`: optional `node` (runtime ID, name, `@name`, or role) and `via` (relay runtime ref).
   - `http_request`: optional `node` and `via`.
   - `session_open`: optional `node` and `via` (returns `session_id` bound to that node so `session_send`, `session_read`, `session_close` route transparently).
   - `listener_open`: optional `node` (binds callback listener on the designated OOB worker and streams callback events back to the task).
2. **Parallel Sub-Task Fan-Out (`Agent` with `node` / `via` / `task_id`)**:
   - Extends the resident `Agent` tool with optional `node`, `via`, and `task_id` parameters (`run_in_background` supported), running an isolated sub-agent worker pinned to `node` (and optional `via`) against a shared or separate `PWN-N` engagement, mirroring live progress to that node's CLI stream and merging all structured discoveries into the shared World Graph.
3. **Natural-Language Fleet Management (`configure_runtime`)**:
   - Supports `action="fleet"` (`node_action`: `list` | `add_ssh` | `remove` | `set_relay` | `mint_token`) synchronized with `pwnterm-settings` and `schema_contract_test.go`.
4. **Prompt Discipline**:
   - Base system prompt stays untouched (`<= 8600` chars) to preserve prompt-cache prefix stability.
   - A compact `[Online Fleet Nodes]` block is appended to dynamic tail context **only** when one or more remote nodes are online.

---

## 6. Web Console UX (`web-ui/`)

1. **Fleet View & Sidebar Roster**:
   - Node cards showing role badge, online latency, egress IP, internal CIDRs, detected CLI tools, active sessions/listeners, `+ Connect SSH Host` modal, one-liner token pairing tab, `Set Default Relay`, and `Disconnect / Revoke`.
2. **Multi-Node Split-Pin Live CLI (`CliView.tsx`)**:
   - Pin up to 3 nodes side-by-side in a live split grid, or switch to a unified fleet timeline color-tagged by `@node`.
   - `@node` autocomplete popover and optional `via @relay` selector in `CliComposer`.
3. **Provenance Filters & Pills**:
   - `@node` and `→ @relay` badges + node filter dropdown across Attack Surface (`AssetsView`), Findings (`FindingsView`), Evidence Vault (`EvidenceView`), HTTP Traffic (`TrafficView`), and Issue Drawer timeline.

---

## 7. Verification & Acceptance Criteria

1. **Static & Unit Gates**: `golangci-lint run ./...` (`0` issues), `go test -count=1 -race ./...`, `schema_contract_test.go`, `cd web-ui && npm test && npm run build`.
2. **Real Multi-Process E2E (`internal/daemon/fleet_e2e_test.go`)**:
   - Coordinator + 3 real `pwnterm drone` subprocesses (`recon-node`, `verify-node`, `relay-node`) + isolated loopback target server.
   - Validates zero-key drone environment, live streaming remote `Bash`, cross-node `node="verify-node" via="relay-node"` HTTP/TCP splicing, fail-closed `DialScoped` rejection on out-of-scope targets at `relay-node`, provenance persistence (`runtime_id`, `via_runtime_id`, `relay_audit`), and `verify-bundle` integrity on the merged multi-node `PWN-1` task.
3. **Live Model Eval (`internal/cli/eval_fleet_test.go`)**:
   - End-to-end LLM evaluation verifying multi-node selection from the Fleet Roster, cross-node `via` routing, and multi-node evidence synthesis.
