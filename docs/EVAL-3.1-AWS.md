# Real AWS multi-host browser E2E (v3.1.0, 2026-12-18 HST)

This run verifies PwnTerm's Fleet remote-browser path with **real EC2 servers, real network and real Chrome** — not
in-process test doubles. Total runtime was a few minutes; all resources were destroyed and verified gone afterwards.

## Environment

- AWS account `063582943959`, region `us-east-1`; dedicated VPC `10.30.0.0/16` tagged `PwnTermE2E=true`.
- Four `t3.micro` Ubuntu 24.04 instances (key pair `pwnterm-e2e-v310`, SSH key SHA256 `Ob0i4v66ld3euKBFzPKQqUtcwBeLBzbsTRUc2OyJj5E=`):
  - **hub** `3.237.195.30` (private `10.30.1.89`) — ran the v3.1.0 Linux binary, embedded companion/Fleet, agent driver, mock model.
  - **recon** `98.84.49.4` (private `10.30.1.10`) — browser drone `aws-browser-a`, Google Chrome 159.
  - **jumpbox** `13.220.142.105` (private `10.30.1.121`, secondary ENI `10.30.0.10`) — browser drone `aws-browser-b`, Google Chrome 159.
  - **lab-target** `44.211.184.248` (private `10.30.1.97`, secondary ENI `10.30.0.20`) — systemd-served Python HTTP page on `:8080`; public only on 8080 + SSH.
- Security groups: SSH + the hub companion/Fleet port + lab 8080; internal traffic between instances allowed; no public CDP/debug port.
- Instances used the official release binary (`pwnterm-linux-amd64`, v3.1.0) and Chrome from Google's official `.deb`.

## What ran

The hub ran a deterministic OpenAI-compatible mock model (`mock_model.py`) against the real CLI (`pwnterm -p --json --yes`):

1. `ToolSearch` loaded the deferred `browser` tool; `configure_engagement` created task `PWN-1`/`tsk_a4bbfb7bad7d`
   with scope `44.211.184.248`.
2. The first `browser open node=aws-browser-a` auto-started the hub's embedded companion/Fleet; the harness then
   enrolled both drones from the hub with `pwnterm node add ubuntu@… --role worker --ephemeral --identity …`
   (SSH-stdio supervisor, binary auto-uploaded).
3. The model opened `http://44.211.184.248:8080/` on **aws-browser-a**, typed `aws-e2e` into `#name`, clicked
   `#go`, verified `AWS-E2E-OK:aws-e2e` in the snapshot and took a full-page screenshot.
4. It opened `http://44.211.184.248:8080/b` on **aws-browser-b**, verified the page and took a second screenshot.
5. While both live remote sessions were open, a separate harness script polled the hub Web API:
   - `GET /api/v1/fleet/nodes` → 2 nodes
   - `GET /api/v1/browser/sessions` → 2 **remote** sessions, one on each node
   - `GET …/{id}/frame` → 200 `image/png` (13,830 and 12,555 bytes)
   - `GET …/{id}/events` → 5 and 3 safe events
   - `POST …/{id}/annotations` → 201; `GET` → 200 count 1
   - `POST …/{id}/control` take/release → 200
6. After the CLI exited, the coordinator DB was checked on the hub:
   - `tasks=1`, `runs=1`
   - `traffic=4`, all `source=remote_browser`, host `44.211.184.248:8080`, status 200, runtime IDs from **both**
     drones (`rt_98.84.49.4`, `rt_13.220.142.105`): `/`, `/b`, `/favicon.ico`
   - `evidence=2` (kind `screenshot`, distinct SHA-256), `artifacts=2`

Result: `CLI_RC=0`, `NODE_A_RC=0`, `NODE_B_RC=0`, `WEB_CHECKS_RC=0`.

## Evidence

All under [`docs/eval/aws-browser-e2e-3.1/`](eval/aws-browser-e2e-3.1):

- [`orchestrator.log`](eval/aws-browser-e2e-3.1/orchestrator.log), [`web_checks.log`](eval/aws-browser-e2e-3.1/web_checks.log), [`web_checks.json`](eval/aws-browser-e2e-3.1/web_checks.json)
- [`web_sessions.json`](eval/aws-browser-e2e-3.1/web_sessions.json), [`web_nodes.json`](eval/aws-browser-e2e-3.1/web_nodes.json), [`web_annotations.json`](eval/aws-browser-e2e-3.1/web_annotations.json)
- [`web_events-node-a.json`](eval/aws-browser-e2e-3.1/web_events-node-a.json), [`web_events-node-b.json`](eval/aws-browser-e2e-3.1/web_events-node-b.json)
- [`db_summary.txt`](eval/aws-browser-e2e-3.1/db_summary.txt), [`node-a.log`](eval/aws-browser-e2e-3.1/node-a.log), [`node-b.log`](eval/aws-browser-e2e-3.1/node-b.log), [`cli.out`](eval/aws-browser-e2e-3.1/cli.out), [`mock_events.log`](eval/aws-browser-e2e-3.1/mock_events.log)
- [`frame-node-a.png`](eval/aws-browser-e2e-3.1/frame-node-a.png), [`frame-node-b.png`](eval/aws-browser-e2e-3.1/frame-node-b.png) — the actual Web viewport frames captured from the two remote sessions.
- [`cleanup.txt`](eval/aws-browser-e2e-3.1/cleanup.txt) — final verification: `FINAL_ACTIVE=0`, `FINAL_VPCS=0`, `FINAL_KEYS=0`.

## Scope and limits of this AWS run

- **Covered:** real Fleet `node` remote browser open/snapshot/type/click/screenshot on two EC2 hosts; real Chrome;
  SSH-stdio supervisor and binary auto-upload; real coordinator TrafficStore records from both runtimes; Web
  list/frame/events/annotations/control; screenshot evidence/artifacts; cleanup.
- **Not covered in this AWS run:** `via` relay sessions, remote upload/download/dialog/console/HAR over real AWS,
  operator input on a real remote session (take/release was tested, not click/text), login/2FA/captcha handoff,
  LLM quality (a deterministic mock model drove the tool calls; the product path was real).
  Those paths have real-Chrome + real in-process drone tests in `internal/daemon` / `internal/drone`; see
  [`EVAL-3.1.md`](EVAL-3.1.md).
- The lab is a small static page, not a complex app. The point of this run is infrastructure/transport/evidence
  fidelity, not a web-automation capability score.
