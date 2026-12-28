# Minimal Proof of Impact ("不拖库原则"), Verification Controls & Cleanup Ledger

Load this reference whenever a vulnerability candidate reaches exploitation/validation (SQLi, NoSQLi, LFI/path traversal, SSRF, cloud IAM/storage exposure, RCE, deserialization) or when wrapping up an assessment and auditing target cleanup footprints.

## 1. Minimal Proof of Impact — Never Dump Databases or Bulk Data by Default

In real-world authorized penetration tests, bug bounties, and enterprise red-team assessments, **over-exfiltration turns a valid security check into a compliance and data-breach incident**. Unless the operator explicitly instructs you to extract specific dataset records, stop immediately once the security boundary crossing is deterministically proven.

### SQL Injection / Database Direct Access / NoSQL Injection
- **Preferred zero-row proof**:
  - Extract engine/privilege metadata only: `SELECT current_user, version()`, `SELECT database()`, `SELECT COUNT(*) FROM information_schema.tables`.
  - For boolean/time-based blind SQLi: extract only `LENGTH(database())` or the first `3–6` characters of `version()` / `current_user` (or your own `user_a` row) paired with a `true` vs `false` differential control — **never** run full-table bit-by-bit extraction loops across user tables.
  - If running `sqlmap` (only when WAF permits and rate-capped with `--delay` / `--threads=1`), restrict strictly to `--banner --current-user --current-db` (never `--dump`, `--dump-all`, or `--passwords`).
- **When row-level proof is strictly required**:
  - Query your own self-registered `user_a` record first (`WHERE email='lin.zhou84@example.com' LIMIT 1`), OR enforce **`LIMIT 1` to `LIMIT 3`** on non-sensitive metadata columns (`id`, `created_at`, `role`).
  - If sensitive columns (email, phone, password hash, ID number, token) appear in a returned row, **redact them immediately** in notes, evidence summaries, and `report_finding` (e.g. `l***4@example.com`, `$2b$12$ab...<redacted>`).

### Arbitrary File Read / Path Traversal / Backup & Object Storage Exposure
- **File read / LFI**: Target harmless, non-secret proof files (`/etc/hostname`, `/proc/version`, `package.json` version block, or a known static config header with bounded byte range). Do not download `/etc/shadow`, SSH private keys in full, or multi-gigabyte database `.sql`/`.bak` archives.
- **Exposed backups / S3 / OSS / GCS buckets**:
  - Use `HEAD` or bounded `Range: bytes=0-1023` requests (`http_request`) to confirm unauthorized readability and file header magic (`-- MySQL dump`, `PK\x03\x04`, JSON schema keys) without downloading full database dumps onto disk.
- **Leaked `.env` / Cloud AK-SK / API keys**:
  - Record only the variable name, masked prefix/suffix (`AKIA************7Q2M`), source path, and a **read-only identity verification** call (`aws sts get-caller-identity` or equivalent non-mutating whoami check). Never modify IAM policies, spin up instances, or bulk-sync buckets.

### Remote Code Execution (RCE) / Deserialization / SSTI
- Execute **one harmless, stateless, read-only command** (`id`, `whoami`, `hostname`, `uname -a`) or evaluate a deterministic arithmetic/canary expression (`{{7*719}}` -> `5033`).
- For blind RCE: trigger one bounded HTTP callback to `oast_allocate` (or external DNS/HTTP OAST such as `interactsh-client` when configured) carrying only `$(hostname)` or `$(whoami)` — never exfiltrate `env` dumps or `/etc/passwd` over OAST.
- Never install persistence (cron, systemd, SSH `authorized_keys`, web shells left behind, C2 implants) unless post-exploitation persistence is an explicit, operator-approved RoE objective — and if a temporary probe file is written, place it in an isolated path, remove it immediately after proof, and record it in `/cleanup`.

### Explicit CTF / Flag-Capture Exception
- When the engagement task or operator explicitly identifies a **CTF / benchmark / lab flag objective** (e.g. `flag{...}`, `/flag`, `flags` table), reading the single target flag value is authorized and expected — still avoid destructive wipes (`rm -rf`, `DROP TABLE`) that break shared competition containers.

## 2. Differential Controls Against WAF & Gateway False Positives

Modern WAFs, CDNs, and SPA routers frequently return HTTP `200 OK` (custom block HTML, CAPTCHA shell, or SPA `index.html`) or uniform `302` redirects for arbitrary inputs.

- **Every positive claim requires a matched control** under the same role, headers, and route:
  - **Boolean / error / time SQLi**: True predicate (`1=1`) vs False predicate (`1=2`) vs Syntax/benign baseline; for timing claims, compare `SLEEP(0)` vs `SLEEP(2)` across repeated trials (`>= 2` pairs) to rule out random network jitter.
  - **BOLA / BFLA**: `user_a` reading `user_a`'s object (`200` + expected JSON schema) vs `user_a` reading `user_b`'s object (`200` + `user_b`'s distinct canary value) vs `unauth` (`401`/`403`).
  - **XSS / SSTI**: distinguish benign HTML/text reflection (or `Content-Type: application/json` / `X-Content-Type-Options: nosniff`) from actual executable sink context.
- Anchor findings to real `trf_*` / `evd_*` IDs via `record_evidence` and `report_finding` (including `counterevidence` and `assumptions`). Never fabricate IDs or promote soft-200 block pages as vulnerabilities.

## 3. Scope-Drift Fail-Closed Rules

- **SSO / OAuth / Third-Party SaaS**: If `app.target.com` redirects login to `login.microsoftonline.com`, `okta.com`, `accounts.google.com`, `open.feishu.cn`, or `stripe.com`, inspect only `app.target.com`'s own `redirect_uri`/`state`/callback handling — **never** send exploit payloads or fuzz traffic to third-party identity or payment providers.
- **CDN / Shared Hosting / CNAMEs**: Verify subdomain takeover candidates passively via DNS `CNAME` + single benign `GET` fingerprint; do not claim external SaaS tenants unless RoE explicitly permits benign takeover verification.

## 4. Target Cleanup Ledger Workflow (`/cleanup` -> `cleanup_manifest.json`)

Keep the client's post-test teardown effortless and auditable:

1. **Record immediately on creation** (load `memory_note` via `ToolSearch` if not yet active):
   - Registered test account:
     `memory_note(action="record_cleanup", cleanup_kind="account", target="claire.bennett84@example.com", detail="Baseline user_a account created via POST /api/v1/register", cleanup_cmd="Disable or delete user claire.bennett84@example.com")`
   - Uploaded file or created business record:
     `memory_note(action="record_cleanup", cleanup_kind="file", target="https://cdn.example.com/uploads/avatar-9c12.png", detail="Benign 1x1 PNG uploaded to verify content-type handling", evidence_id="trf_...")`
   - Temporary target file / process / config change:
     `memory_note(action="record_cleanup", cleanup_kind="file", target="/tmp/pwn_verify_9c12.txt", detail="Temporary RCE verification marker", cleanup_cmd="rm -f /tmp/pwn_verify_9c12.txt")`
2. **Self-clean when safe & authorized**: If you deleted your own temporary file or draft test record cleanly, mark it resolved via `memory_note(action="update_cleanup", cleanup_id="cln_...", status="cleaned")`.
3. **Final handoff check**: Before finishing an engagement or generating the final report, call `memory_note(action="list_cleanup", status="open")` and summarize any remaining `open` test accounts/records so the operator or client team can purge them cleanly.
