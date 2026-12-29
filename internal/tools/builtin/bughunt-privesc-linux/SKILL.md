---
name: bughunt-privesc-linux
description: Linux host privilege boundary audit.
triggers: linux privesc, sudoers audit, sudo -l, suid binary, linux capabilities, cap_setuid, cap_sys_admin, writable systemd, /etc/sudoers, sudoers 审计, suid 审计, linux 提权, 本地提权审计, suid 提权
priority: 15
license: MIT
version: 1.0.0
provenance: original PwnTerm playbook; not copied from third-party skill packs
---

# Linux Privilege Boundary — local privilege escalation audit playbook

Original PwnTerm playbook, MIT-licensed, v1.0.0. Use only on an authorized in-scope target host or container session with recorded scope and RoE. Evaluates sudoers rules, SUID/SGID binaries, file capabilities, scheduled units, and service path permissions.

## Trigger signals
- Operator asks for a Linux local privilege-escalation audit, `sudoers` review, SUID/capability binary triage, or systemd/cron write-permission boundary check on an authorized target host.
- An authorized low-privilege shell session or unpacked root filesystem image is being audited for local user-to-root or service-to-root escalation paths.
- Do not activate on remote web application reviews or on the operator's own local workstation.

## Preconditions
- Verify the target host/container identity (`hostname`, IP) matches recorded engagement scope and RoE (never run host privesc checks on the operator's own machine unless explicitly designated as a sandboxed lab target).
- Load `bin_triage` and `record_evidence` via `ToolSearch` when inspecting custom SUID/capability ELF binaries.
- Prefer read-only metadata inspection (`stat`, `getcap`, `sudo -n -l`, `bin_triage`) and never overwrite system binaries, `/etc/passwd`, or `/etc/sudoers`.

## Steps
1. Record baseline identity and containment context (`id`, `/proc/self/status` CapEff/NoNewPrivs, container/cgroup markers, mount flags such as `nosuid`).
2. Audit `sudo` policy non-interactively (`sudo -n -l` or readable sudoers fragments): check `NOPASSWD` commands, wildcard argument handling, `SETENV` (`LD_PRELOAD`/`PYTHONPATH`), and relative binary paths.
3. Audit SUID/SGID and file-capability binaries (`getcap -r / 2>/dev/null`): inspect non-standard ELF binaries with `bin_triage` to check `RPATH`/`RUNPATH`, unsafe imports (`system`/`popen`), and missing mitigations.
4. Audit root-executed scheduled tasks and service units (`/etc/crontab`, `/etc/cron.*`, systemd `.service`/`.timer` units): check whether low-privilege users have write permission on the executed script, parent directory, or imported library path.
5. Run negative controls: verify `nosuid` mount options, `PR_SET_NO_NEW_PRIVS` (`NoNewPrivs: 1`), AppArmor/SELinux enforcement, and root-owned parent directory permissions before claiming an escalation path.
6. Capture read-only command output as `evd_...` (and any associated `trf_...` if delivered via web/API), pass the triage gate, and submit with `report_finding`.

## Request / payload patterns (minimal, non-destructive)
- Read-only containment & privilege check: `id && grep -E '^(NoNewPrivs|CapEff|Seccomp):' /proc/self/status && findmnt -no TARGET,OPTIONS /`.
- Custom SUID/capability ELF inspection: `bin_triage` with `{"path": "/opt/custom/helper"}` to inspect `mitigations.rpath`, `mitigations.runpath`, `mitigations.pie`, and `categorized_imports.process_exec`.
- Scheduled unit permission audit: `stat -c '%a %U:%G %n'` on target unit files, `ExecStart` binaries, and parent directories without modifying any file.
- Never replace production root binaries, plant persistent backdoors, or run kernel crash exploits.

## Negative control
- `NoNewPrivs: 1` (common in hardened containers and systemd services) or a `nosuid` filesystem mount blocks SUID and file-capability privilege gain — verify both as mandatory negative controls.
- A world-writable symlink is NOT writable target proof; inspect the resolved target inode (`stat -L`) and parent directory sticky-bit (`1777`).
- Rule out soft-200 management API status responses or kernel CVE version-banner guesses where distro backport patches are already applied.

## Common false positives
- Standard distro SUID binaries (`passwd`, `su`, `mount`, `umount`, `chage`, `pkexec` on patched versions) reported merely for having the SUID bit set.
- `NoNewPrivs: 1` or unprivileged user-namespace root (`uid 0` mapped to unprivileged host uid) mistaken for host root escalation.
- Kernel version banner matching an unverified CVE without checking package patch level (`dpkg -l` / `rpm -q`) or required sysctl preconditions.
- Cron or systemd scripts that are readable by low-privilege users (disclosing non-secret logic) but strictly owned `0755 root:root` in root-owned directories.

## Evidence required
- Real `evd_...` artifact/session evidence IDs (and `trf_...` where applicable) containing `id`, `/proc/self/status`, `findmnt`, `stat -L`, and `bin_triage` or `sudo -n -l` output.
- Role matrix: current local user/UID × target UID/capability (`root` / service user) → expected OS isolation vs observed writable execution vector.
- Benign proof-of-boundary only (e.g. non-destructive `id` output under authorized `sudo -n` test, or read-only `stat` + `ExecStart` proof when execution would mutate production state).

## Mapping
- CWE-250 (Execution with Unnecessary Privileges), CWE-269 (Improper Privilege Management), CWE-732 (Incorrect Permission Assignment for Critical Resource), CWE-426 (Untrusted Search Path).
- MITRE ATT&CK: T1548.001 Setuid and Setgid; T1548.003 Sudo and Sudo Caching; T1574.006 Dynamic Linker Hijacking; T1053.003 Cron; T1078 Valid Accounts.
- Bugcrowd VRT: Privilege Escalation / Local Configuration Misconfiguration (score actual local-to-root or container-boundary impact).
- CVSS 3.1: local low-privilege user to root without interaction `CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H` (7.8); container-to-host boundary crossing raises `S:C` (8.8).

## Reporting
- `report_finding`: title (`Linux Privesc: <local user> can escalate to <target user> via <binary/unit/sudo rule>`), severity, target, category (`privilege-escalation`), confidence, description, impact, reproduction (read-only steps + `evd_...` / `trf_...`), remediation (remove unnecessary SUID/capabilities, pin absolute paths and drop `SETENV`/wildcards in sudoers, set `0755 root:root` on root cron/systemd paths, enable `NoNewPrivs=yes`), `cvss_vector`, `counterevidence`, `assumptions`, and `evidence_ids`.

## Hard rules
- Stay strictly inside recorded target scope and RoE; no brute force against local passwords, no kernel DoS payloads, and no persistence mechanisms.
- Read-only / GET-first (`GET/HEAD` for APIs, `stat`/`getcap`/`bin_triage` for hosts) inspection first; never overwrite system files or configurations.
- Never fabricate command output, `evd_...` / `trf_...` IDs, UIDs, or file permissions.
- Redact password hashes (`/etc/shadow`), SSH keys, tokens, and environment secrets.

## Triage & evidence-hygiene gate (apply before any report_finding)
Answer all seven; any "no" keeps the finding as candidate or drops it:
1. Asset — is the exact host, path and parameter in recorded scope and inside RoE exclusions/rate limits?
2. Role — which recorded identity role and tenant sent the request, and which role should have been allowed or denied?
3. Claim — what exact boundary is crossed (object owner, admin-only function, unauthenticated file, server-side fetch)?
4. Observed diff — which real `trf_...` traffic/evidence ID shows protected data or a privileged action actually crossing the boundary, compared with the baseline?
5. Negative control — which control rules out soft-200, cache, public-by-design, own-object, stale/own token or missing auth?
6. Repro — would a second replay of the same recorded requests reproduce the diff (GET/HEAD/OPTIONS only; writes need approval and a disposable object)?
7. Scope & hygiene — is it in scope, non-destructive, minimal proof, with secrets/PII/cookies/tokens redacted and status honest (verified only with deterministic oracle/operator confirmation; never fabricated IDs, statuses or responses)?
Hygiene: cite traffic/evidence IDs instead of pasting raw cookies, Authorization headers, tokens, passwords or PII; keep raw data in the store; stop and record the stop on out-of-scope; on WAF/rate-limit, keep the rate low and try authorized one-variable WAF-aware bypass (waf-bypass.md) before recording a dead-end.
