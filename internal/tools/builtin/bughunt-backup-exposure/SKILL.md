---
name: bughunt-backup-exposure
description: Backup/sensitive-file exposure.
triggers: backup exposure, exposed backup, backup leak, leaked backup, backup file, backup files, backup archive, backup download, unauth backup, unauthenticated backup, backup.zip, backup.sql, www.zip, database dump, db dump, sql dump, .env.bak, config.php.bak, directory listing, sensitive exposure, unauthenticated sensitive exposure, unauthenticated exposure, unauth exposure, sensitive data exposure, 备份泄露, 备份暴露, 备份文件, 备份下载, 备份目录, 敏感备份, 未授权备份, 未授权访问备份, 网站备份, 源码备份, 配置备份, 目录浏览, 目录索引, 敏感数据暴露, 敏感信息暴露
priority: 13
license: MIT
version: 1.0.0
provenance: original PwnTerm playbook; not copied from third-party skill packs
---

# Backup / sensitive-file exposure playbook

Original PwnTerm playbook, MIT-licensed, v1.0.0. Use only inside an authorized engagement with recorded scope and RoE. Focus: unauthenticated or low-privilege access to backup archives, dumps, config files, source artifacts and directory listings.

## Trigger signals
- Operator asks for backup exposure, unauth sensitive-file exposure, exposed `.env`/`.git`/DB dumps, directory listing, leaked config/source archives.
- Observed: directory listing pages, leftover archives (`.zip`, `.tar.gz`, `.sql`, `.bak`), dotfiles (`/.env`, `/.git/HEAD`), config backups, or references to dumps in JS/robots/sitemap.
- Do not activate on ordinary backup/ops work (writing a backup job, storage policy) that is not about exposure testing.

## Preconditions
- Confirm target host and paths are in recorded scope/RoE; GET/HEAD only, no write/upload/delete.
- Use a small, signal-derived probe list. No full wordlist, no directory brute force/fuzzing at scale unless the operator explicitly approved it and the RoE permits rate-limited probing.
- Review public discovery inputs first: `robots.txt`, `sitemap.xml`, HTML comments, JS/source maps, `/openapi.json`, directory listings.
- Read only the minimum bytes needed to prove the leak; do not download or exfiltrate an entire database or archive.

## Steps
1. Collect signals: `robots.txt`, sitemap, HTML comments, JS bundles/source maps, public API docs, directory listing pages and any archive/config paths named in scope.
2. Probe a small targeted set of conventional sensitive paths with `http_request` GET/HEAD, one request at a time at a conservative rate: `/.env`, `/.git/HEAD`, `/backup.zip`, `/backup.sql`, `/db.sql`, `/dump.sql`, `/site.tar.gz`, `/www.zip`, `/config.php.bak`, `/appsettings.json`, `/web.config`, `/.svn/entries`, `/.DS_Store`, `/backup/`, `/files/`, `/uploads/`. Do not brute-force unknown names.
3. Negative control: request a random nonexistent path of the same shape (e.g. `/__pwnterm_control_<random>.zip`). If the app is a catch-all SPA returning 200 HTML for anything, status alone is invalid.
4. Verify the body actually contains sensitive content: real config keys, DB connection strings, credentials, source code, user data or backup metadata. A directory listing with only public static files is low impact.
5. Confirm the access boundary: replay as `unauth` (no Cookie/Authorization) and compare with the authenticated/low-privilege request. A 302 to a login page followed to 200 is not exposure.
6. Check it is not intentional/stale/cached: content type, `Last-Modified`, `ETag`, sample/placeholder markers, CDN cache headers. Confirm the response is live from the target.
7. Record path, final URL, status, content type, byte length, hash, minimal redacted excerpt and traffic ID. Do not modify or delete the file and do not expand to other users' data.
8. Run the triage gate before `report_finding`; mark candidate unless a deterministic oracle or operator confirms it.

## Request / payload patterns (minimal, non-destructive)
- `HEAD /.git/HEAD` then `GET` only if promising; `GET /.env`, `GET /backup.zip`, `GET /db.sql`.
- Directory checks: `GET /backup/`, `GET /files/`, `GET /uploads/`.
- Config/source backups: `/.env.bak`, `/config.php.bak`, `/appsettings.json`, `/web.config`, `/docker-compose.yml`, `/.DS_Store`, `/.svn/entries`.
- No `POST`/`PUT`/`DELETE`, no upload, no archive extraction beyond a bounded listing, no brute-force wordlists.
- For the unauth check, omit `Cookie` and `Authorization` headers; do not follow redirects blindly.

## Negative control
- A random nonexistent path must return a 404/403 (or a real not-found page), not the 200 SPA shell.
- For catch-all apps require a sensitive marker in the body (e.g. `DB_PASSWORD`, key names, SQL dump header) — not just HTTP 200.
- Confirm an auth redirect is not silently followed to a login page returning 200; check final URL/status.
- Check cache headers: exclude content that is public/cached by design.
- A directory listing only of public assets is not sensitive exposure.

## Common false positives
- SPA/catch-all fallback returning 200 `index.html` for every path.
- File exists but is a placeholder/demo/sample or contains no secrets.
- `.git/HEAD` reachable but objects absent — repo path disclosure only, low severity.
- WAF/block/challenge page returning 200 with different content.
- Directory listing exposing only public static assets or documentation.
- Data intentionally public (public assets, docs, sample config).
- 302 to login counted as access.

## Evidence required
- Real `trf_...` traffic ID (and `evd_...` evidence ID if recorded) for the request and for the negative control.
- Role matrix: `unauth` vs authenticated/low-privilege → expected vs observed (status + content); state whether the exposure is unauthenticated or only cross-role.
- Status, content type, byte length, hash, final URL, redirect chain, and whether auth headers/cookies were omitted.
- Minimal redacted body excerpt showing the sensitive marker; never dump full credentials or entire files into the report.
- A bounded, redacted artifact if applicable, plus evidence ID and chain of custody.
- Severity basis: which data category and impact, not just "returned 200".

## Mapping
- CWE-530 Exposure of Backup File to an Unauthorized Control Sphere; CWE-538 Insertion of Sensitive Information into Externally-Accessible File or Directory; CWE-552 Files or Directories Accessible to External Parties; CWE-200 Exposure of Sensitive Information to an Unauthorized Actor.
- OWASP Top 10 2021 A05 Security Misconfiguration; OWASP API Security Top 10 2023 API8 Security Misconfiguration.
- MITRE ATT&CK: T1552.001 Credentials In Files; T1213 Data from Information Repositories; T1190 Exploit Public-Facing Application.
- Bugcrowd VRT: Sensitive Data Exposure > Disclosure of Secrets (publicly accessible asset P1 / internal asset P3) when secrets are exposed; Server Security Misconfiguration > Directory Listing Enabled > Sensitive Data Exposure for listing-only cases. Confirm the current VRT.
- CVSS 3.1: unauthenticated secret exposure, e.g. `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` (7.5); non-sensitive listing is lower. Score the actual content.

## Reporting
- `report_finding`: title (`Unauthenticated backup exposure: <path> discloses <secret class>`), severity, target/url, category, confidence, description, impact, reproduction with `trf_...` IDs, minimal redacted request/response, remediation (remove from webroot, deny dotfiles/backup extensions at the server, rotate exposed credentials, audit access logs, add a deploy check, return 404), cvss, evidence_ids.
- State verified vs candidate; say which paths were checked and which were not tested — never claim "no exposure" for untested paths.

## Hard rules
- Stay inside recorded scope/RoE; GET/HEAD only; no brute force, large wordlists, uploads, deletes or destructive requests.
- Minimal download only; no mass exfiltration; do not use exposed credentials; redact secrets/PII in all notes and reports.
- On WAF/rate-limit, keep the rate low and try authorized one-variable WAF-aware bypass (waf-bypass.md); never fabricate status codes, content, evidence IDs or responses.
- Do not report a 200 without content proof; a failed negative control invalidates the finding.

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
