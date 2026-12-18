# Security Policy

PwnTerm is an offensive security tool built for **authorized** security testing. We take the security of PwnTerm itself seriously — especially the controls that keep the agent inside an engagement scope, the proxy/egress locks, and the local and remote control planes that steer it.

This policy explains how to report a vulnerability privately, what is in scope, and how we handle reports. It also summarizes the operator-side security model; it is not a substitute for your own risk assessment or legal review.

## Supported versions

| Version | Supported |
| --- | --- |
| `1.2.x` | ✅ Current release line — security fixes land here |
| `1.1.x` and earlier | ❌ No longer supported |

Please verify a finding against the latest `1.2.x` release (or the current development branch, such as `v1.2.0-dev`) before reporting. Include the output of `pwnterm version` and, when building from source, the commit SHA.

## Reporting a vulnerability

**Do not open a public GitHub issue, discussion, or pull request for a suspected vulnerability.**

Use **GitHub private vulnerability reporting**:

- **https://github.com/expiol/pwnterm/security/advisories/new**

This opens a private GitHub Security Advisory visible only to you and the maintainers. GitHub Security Advisories are also where we track, fix, and publish confirmed vulnerabilities.

If the "Report a vulnerability" button is not available on the repository's **Security** tab, open a minimal public issue asking the maintainers to enable private reporting — **do not include vulnerability details, exploit steps, secrets, or target data in that issue**.

A useful report includes:

- affected version (`pwnterm version`), commit if built from source, OS/architecture, and install method (install script, Homebrew, npm, `go install`, local build);
- the affected component (CLI/TUI, egress proxy/scope gateway, permission/approval engine, `/remote` companion, `pwnterm hub`, MCP bridge, provider adapters, session/background tasks, installers, npm package, Homebrew formula, release tooling);
- impact and required preconditions (for example: "needs an attacker who can already write to the user's shell" is very different from "reachable from an unauthenticated network request");
- minimal reproduction steps or a proof of concept using **loopback or owned fixtures**, never third-party systems;
- any suggested fix or mitigation.

Redact API keys, tokens (`pwn_rt_...`, loopback/hub tokens, passwords), target credentials, client data, prompts, traffic captures, and personal data from reports, logs, traces, and screenshots. Use a throwaway test environment and synthetic data.

## Response expectations

PwnTerm is a volunteer-maintained open-source project. Reports are handled on a **best-effort basis**; we do not guarantee a response time, a fix deadline, or a bug bounty payment.

- We use the GitHub Security Advisory thread to acknowledge, investigate, and coordinate disclosure with you.
- We may ask for clarification, reproduction details, or a safer test setup.
- Once a fix is ready, we publish a GitHub Security Advisory (and release notes / `CHANGELOG.md` entry), credit the reporter unless they prefer otherwise, and coordinate a disclosure date.
- If a report is out of scope or not a security issue, we will explain why on the advisory thread.
- Please keep the details private until an advisory is published or a disclosure date is agreed. We will not publish your identity or report content without consent, except as required by law.

## Scope

### In scope — PwnTerm's own code, binaries, and release artifacts

- **Scope and egress enforcement bypasses**: leaving the active engagement scope; bypassing the pinned egress proxy or its fail-closed lock; reaching loopback, RFC1918, or cloud-metadata addresses despite the documented rules; redirect/DNS/rebinding tricks against `WebFetch` or the HTTP tools; proxy-bypass flags/env that slip past the shell safety classifier.
- **Permission and approval bypasses**: running writes, edits, `WebFetch`, mutating or unannotated MCP tools, scope/proxy/permission/runtime changes, or unknown tools without the documented approval; plan-mode overreach; `--yes` or `/tools install --yes` exceeding its documented scope; raw-socket/DNS tools running without an ask.
- **Remote control plane**: authentication or token weaknesses in the `/remote` companion and `pwnterm hub`; Origin/JSON/CSRF guard bypass; approval `promptId` ownership bypass; session or task ownership mix-ups; fallback UI/CSP/XSS issues; Web bundle checksum/integrity or update-channel weaknesses.
- **Secret handling**: exposure of API keys, tokens, or credentials through logs, `--debug`/trace output, `config show`/`profiles`, approval cards, command-line arguments, error messages, or file permissions.
- **Session, MCP, and background-task isolation**: cross-task session access, stale MCP tools, command/process-group leaks, or escaping configured concurrency, timeout, or retention bounds.
- **Provider adapters**: sending credentials to the wrong endpoint or provider, weakening TLS/pinning, or accepting error/malformed responses (for example HTTP 200 error envelopes, HTML/non-SSE bodies, unknown stream events, or streams missing a terminal event) as successful model output.
- **Installers and distribution**: command injection or insecure download/verification in `scripts/install.sh`, `scripts/install.ps1`, the npm `postinstall` flow, Homebrew formula rendering, or release checksums.
- **Memory-safety, denial-of-service, or data-loss bugs in PwnTerm itself** reachable through normal documented use.

### Out of scope

- **Vulnerabilities in systems you test with PwnTerm.** PwnTerm is the tool, not the target; report findings to the owner of that system.
- **Vulnerabilities in third-party providers, models, MCP servers, external tools, or dependencies.** Report those upstream; tell us if PwnTerm's integration makes the impact worse.
- **Attacks that require an already-compromised host, root/administrator, or control of the operator's shell, `~/.pwnterm`, or config.** PwnTerm runs with your privileges by design and is not a sandbox boundary.
- **Issues that require deliberately disabling documented security controls** (for example `bypassPermissions`, `PWNTERM_WEBFETCH_ALLOW_LOCAL=1`, broad `--yes` use, or `allow_private_ips`) and then attacking your own installation.
- **Using PwnTerm against systems you do not own or have written authorization to test.** That is misuse, not a vulnerability in PwnTerm.
- **Hardening suggestions without a concrete security impact**, missing best-practice headers on documentation sites, social engineering, spam, and unvalidated automated-scanner output.

## Safe harbor

We welcome good-faith security research on PwnTerm and will not pursue legal action or ask GitHub to take action against researchers who:

- test only the PwnTerm software and release artifacts, or accounts, systems, and fixtures they own or are explicitly authorized to test;
- avoid privacy violations, data destruction, service disruption, and persistence;
- stop testing and report promptly if they encounter user data, a production system, or a critical issue;
- use the minimum access and data needed to demonstrate a finding, and do not target third-party systems with PwnTerm's offensive features without authorization;
- do not demand payment or conditions beyond coordinated disclosure.

This safe harbor covers our own project only. It does not authorize testing against GitHub, your network or cloud provider, or any third-party target. If you are unsure whether a test is in scope, ask first through private vulnerability reporting.

## Security model and operator guidance

- **PwnTerm executes commands, edits files, and sends network traffic with your OS-user privileges.** It is not a sandbox or container boundary. Run untrusted engagements in a disposable VM/container with least-privilege credentials, and keep backups of anything you cannot lose.
- **Defaults are fail-closed, but operator-configured.** Scope, permission policy, egress/proxy locking, approval prompts, and Web bundle verification are designed to fail closed when uncertain. Approvals, `--yes`, `bypassPermissions`, broad scopes, and documented local-access overrides move that boundary — review what you approve and what is printed by `/status` and `/doctor`.
- **Authorized use only.** You are responsible for having permission to test every target and for complying with applicable law and engagement rules. PwnTerm's scope controls help you stay inside an engagement; they do not grant authorization.
- **Remote exposure.** Do not expose `pwnterm hub` or the `/remote` companion to untrusted networks. Use a strong admin credential, TLS, network controls, and revocable runtime tokens where available. Loopback daemons generate an access token by default; non-loopback listeners require a token or admin account and TLS 1.3 unless `--insecure-allow-http` is explicitly set behind an encrypted tunnel.
- **Credentials and evidence.** API keys live in `~/.pwnterm/config.json` (mode `0600`) and are masked in CLI output; never commit this file, traces, captures, or engagement data. Review reports and bundles before sharing.
- **Supply chain.** Prefer release artifacts verified against `checksums.txt`; the npm `postinstall` flow verifies the platform binary's SHA-256, and `/remote` verifies its Web bundle. Report suspected tampering privately using the process above.

## Disclosure

Once a fix is released, we publish a GitHub Security Advisory for confirmed vulnerabilities, credit the reporter (opt-out available), and list user-visible security changes in [`CHANGELOG.md`](CHANGELOG.md) and the release notes. Please keep details private until the advisory is published or a disclosure date is agreed.
