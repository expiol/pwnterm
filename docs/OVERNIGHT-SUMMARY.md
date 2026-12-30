# Overnight Capability Summary (2026-12-29)

This is the top-level summary of the overnight PwnTerm / PwnTerm-Eval work. The detailed
logs are:

- [CAPABILITY-IMPROVEMENTS.md](CAPABILITY-IMPROVEMENTS.md) — every trace-driven change
- [SRC-TRACE-SUMMARY.md](SRC-TRACE-SUMMARY.md) — per-target coverage and token/cache metrics
- [ARTEX-LAB-COMPARISON.md](ARTEX-LAB-COMPARISON.md) — isolated ARTEX vs PwnTerm comparison
- [REBOOT-RECOVERY.md](REBOOT-RECOVERY.md) — systemd, interrupted runs and resume

## What was tested

- An isolated local WAF lab (baseline 200, `/flag` 403, encoded `/%66lag` 200).
- ARTEX 0.7.2 deployed in an isolated lab network with the free `deepseek-flash` gateway.
- Authorized SERES SRC public-scope Web assets: `ir`, `auto`, `dcs`, `glms`,
  `idp-h5/ierp`, `selfbi:333`, `evm.dfsk/cjma/main`, plus earlier queue coverage.
- Free-gateway live eval scenarios: `basic`, `file`, `progressive`, `bola`.

No high-impact vulnerability was confirmed in the SRC batch. The medium `dcs` trust-gate
candidate and the earlier medium `selfbi` observations are intentionally not submitted as
high-impact findings. Out-of-scope CDN, API and OIDC hosts were blocked or not contacted.

## What was improved

### Offensive / WAF workflow

- Built-in `request_mutator` `waf_bypass` transforms (URL encoding, double encoding,
  path normalization, JSON unicode, case toggle).
- WAF playbook updated for managed challenge fingerprints, browser-solved JS challenges,
  TLS/JS-fingerprint replay, Accept-header soft-200s, 500 auth-failure leads and
  FineBI/FineReport product notes.
- `browser evaluate` now awaits promises; `open`/`navigate`/`new_tab` honor `timeout_ms`.
- `traffic_search` accepts bare hostnames and optional HTTP status filters.
- Candidate findings suggest matching recorded traffic, ranked by URL/path and 2xx/3xx.

### Trace / evidence

- Trace v2: prompt/cache metadata, retry/fallback/error fields, sanitized errors.
- `report_finding` accepts numeric-string CVSS/confidence and only suppresses traffic
  hints when real `TrustTarget` evidence is linked.
- `analyze_trace.py` correlates low-cache turns with prefix and tool-schema changes and
  reports message sizes/cache-read tokens, aggregate cache-read ratio, latency and cost.
- The eval runner now includes a loopback `waf` live scenario: the model must fetch the
  baseline, observe the 403, and reach `/admin` through an encoded raw path.
- Eval runner records `tool_schema_changes`; WAF loopback E2E and free-gateway live eval
  are part of the test surface.

### Runtime / operations

- `--max-turns` removed from all server run/queue scripts; sub-agent default is unlimited
  (explicit caps remain available).
- Scheduler default parallel worker pool raised to 4.
- Daemon, safety watchdog and ARTEX lab-net watcher run as systemd services with
  `Restart=always`; the daemon unit sets `HOME`/`PWNTERM_HOME`.
- `storage.UserHomeDir()` centralizes account-home fallback across storage, audit guard,
  permissions, path expansion, tmux, SSH/plugin/cloud-auth paths and Bash PATH discovery;
  no non-test code calls `os.UserHomeDir()` directly anymore.
- `pwnterm runs --status` helps find interrupted runs; `pwnterm resume` was verified on a
  real interrupted selfbi run (checkpoint_seq=147, 8 turns, 197 s, exit 0).
- `runs --status` and `finding list --status/--severity` reject unknown values instead of
  silently returning an empty table; finding severity is case-insensitive.
- Workspace `finding/task/asset list`, `task show`, `stats` and `target list` now honor
  `--json` instead of ignoring the global flag.

## Verification

- `go test ./... -count=1`: passing (one flaky Bash interrupt test was stabilized).
- `pwnterm-eval` non-live: **28 passed, 3 deselected**.
- Free-gateway live eval: `basic,file,progressive,bola` passed (v45 re-run: 111.7 s).
- Free-gateway `waf` scenario passed in 45.3 s / 6 turns with a high candidate finding
  bound to real traffic evidence.
- Combined `basic,file,progressive,bola,waf` run passed in 100.8 s.
- WAF lab E2E and the v22 traffic-hint E2E passed.

## Current server state

- Release `v3.11.2` published: GitHub release, cross-platform binaries, Web UI bundle,
  npm package and Homebrew formula; server runs the official linux-amd64 asset.
- `pwnterm` binary: `3.11.2`, `sha256 98836ba07a4d949a9816207fee53cb4a6e8774a319ce2ab71e6356b05790647c`; Web bundle `3.11.2`, `sha256 7d6b6e2e7f4b5c1856aef541afcc91dc4e6342e9704330c129e5ab9bbe5b1cb4`.
- `/remote` daemon listens on `*:8787` with the original TLS certificate fingerprint.
- `pwnterm-daemon`, `pwnterm-safety-watchdog`, `pwnterm-artex-labnet`: active.
- `/remote` sessions survive daemon restarts via a persisted cookie secret;
  see [REMOTE-SESSION.md](REMOTE-SESSION.md).
- The headless daemon now exposes the server itself as a local brain node and
  Live CLI; see [LOCAL-NODE.md](LOCAL-NODE.md).
- Live CLI and terminal CLI now share the durable `RunEvent` transcript source;
  see [TRANSCRIPT-UNIFICATION.md](TRANSCRIPT-UNIFICATION.md).
- v3.12.0 adds durable Conversations (Sessions), a Run Console, run history and
  engagement/session/run navigation; see [SESSION-MODEL.md](SESSION-MODEL.md).
- SSH is key-only (`PasswordAuthentication no`, root `without-password`).
- `safety.log`: no new alerts; no SRC queue is auto-started.

## Suggested next work

1. Deeper authenticated/business-logic testing on a small number of high-value assets
   (credentials or disposable test accounts required).
2. A first-class browser-fetch action or same-origin API helper for TLS/JS-fingerprint
   WAFs, if it can be added without bloating the tool schema.
3. Automated resume-on-reboot for queued tasks, after deciding the safety policy for
   automatically resuming external traffic.
