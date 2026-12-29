---
name: bughunt-upload-path
description: Upload, path traversal, LFI.
triggers: file upload, unrestricted upload, unrestricted file upload, arbitrary file upload, upload bypass, webshell upload, upload vulnerability, 文件上传, 上传漏洞, 任意文件上传, path traversal, directory traversal, 路径遍历, 路径穿越, local file inclusion, lfi, arbitrary file read, 任意文件读取, 文件包含, zip slip
priority: 8
license: MIT
version: 1.0.0
provenance: original PwnTerm playbook; not copied from third-party skill packs
---

# Upload & Path Traversal / LFI — Original PwnTerm playbook

Original PwnTerm playbook, MIT-licensed, v1.0.0. Use only inside an authorized engagement with recorded scope and RoE. Applies to upload endpoints, file download/preview routes, archive extraction and file-path parameters. Prove with harmless marker files and in-scope read-only files; never upload a webshell or read secrets outside the agreed proof set.

## Trigger signals
- Operator asks for unrestricted file upload, upload bypass, path traversal / directory traversal, LFI or arbitrary file read.
- Operator asks for file upload / unrestricted upload / upload bypass, path traversal, directory traversal, LFI or arbitrary file read.
- Observed upload form, multipart API, import/archive endpoint, file download/preview route, or path query parameter (`file=`, `path=`, `download=`, `template=`).
- An uploaded file is returned by a different GET route or a filename is reflected into a filesystem path.
- Do not activate for generic web review with no upload/file-path signal.

## Preconditions
Confirm the upload/download route and path parameter are in scope; use a disposable test directory and seeded files.\n- Never upload executable webshells, overwrite application files or read real secrets; use harmless marker content and operator-approved files.\n- Record the normal upload response and download URL; capture the baseline traffic ID.\n- Check storage location, size limits, auth, CSRF and rate limits before probing.

## Steps
1. Map upload and file-read routes from OpenAPI, JS bundles, `sync_recon` and `traffic_search`: `file`, `name`, `path`, `download`, `preview`, `avatar`, import/export and archive endpoints.
2. Baseline: upload a small harmless text/PNG marker with the allowed test identity and record the storage URL, response and `trf_...` id.
3. Test upload controls one at a time: content-type vs extension mismatch, double extension, case/whitespace/Unicode variants, missing auth, size, and whether the stored file is served as active content (browser execution is a separate XSS/upload finding).
4. For path traversal/LFI, start from a known download route and use bounded `../` or encoded variants to reach one operator-approved in-scope marker file; never target `/etc/shadow`, cloud metadata, app config secrets or other users' files.
5. Use read-only probes only; do not overwrite, delete or upload executable files. Test raw route and API variants (encoded slash, null byte, absolute path) one at a time and on WAF keep the rate low and try authorized one-variable WAF-aware bypass (waf-bypass.md).
6. Negative control: request a nonexistent path, a wrong token, and the original safe filename; if all return the same soft-200 shell, the control failed.
7. Record which extensions, paths and storage behaviours were tested and which were not; run the triage gate before `report_finding`. Mark candidate unless a deterministic oracle or operator confirms.
8. If the stored file is executable or served from a sensitive path, treat it as a separate high-impact finding and keep the proof harmless.

## Request / payload patterns (minimal, non-destructive)
- Upload a harmless marker text/PNG (`pwnterm-marker-<random>`), not a webshell; record the response and storage URL.
- Content-type/extension checks: `image/png` content with `.txt`, `.php.txt`, double extension, uppercase/Unicode variants — one at a time, of course only on the authorized test upload route.
- Path probes from a known file route: `?file=../marker.txt`, URL-encoded `%2e%2e%2f`, doubled encoding, and an absolute-path form — only toward an operator-approved in-scope marker file.
- Upload auth controls: missing auth, low-privilege role, expired token; never use another user's file.
- ZIP/archive: a tiny zip with a contained marker filename (`../` names only inside a disposable test archive; no real file writes).
- Route variants: `/files/<name>`, `/download?path=`, `/preview/`, `/api/export?template=`; keep each request minimal and bounded.

## Negative control
- Request a random nonexistent filename/path; it must be rejected and must not return a generic shell.
- A soft-200 SPA or catch-all download page that returns the same HTML for every path is not file read; compare canonical body hash and content-type.
- Wrong token / missing auth returning 401/403/302 is a control, not evidence; record separately if unauth access actually exposes files.
- A file that is served as plain text with a safe content-type is not an executable-upload vulnerability; do not escalate without evidence.
- Rule out CDN/cache and public-by-design assets; confirm the bytes come from the uploaded/requested path.
- Any traversal result must be the exact marker bytes or an approved file, not an error page; list the file path and hashes.

## Common false positives
- Upload accepted but stored under a random name served with a safe non-executable content type; same-origin download is not RCE.
- The application allows images/PDFs by design; arbitrary extension acceptance alone is not executable proof.
- Path traversal attempts returning the same soft-200 shell or an error page; verify actual bytes/hash.
- Public assets (`/static/`, `/assets/`, `/favicon.ico`) and CDN paths are not sensitive file read.
- A filename reflected into the UI without touching the filesystem.
- Blocked attempts/WAF; record them as controls, not findings.

## Evidence required
- Real `trf_...` traffic IDs or `evd_...` evidence IDs for the upload baseline, the forbidden/positive variant, and the negative control; never fabricate IDs.
- Uploaded file name/type/size, where it is stored/served, HTTP status/content-type and a hash of the returned bytes.
- For traversal/LFI: the exact requested path, the operator-approved target marker file, and its hash; never include real secrets.
- Role matrix: uploader role, downloader/viewer role, unauth expectation, and whether the file crossed a tenant/auth boundary.
- Mark candidate until a deterministic oracle or operator confirms; list untested file types/paths.

## Mapping
- CWE-434 (Unrestricted Upload of File with Dangerous Type); CWE-22 (Path Traversal); CWE-23 (Relative Path Traversal); CWE-98 (PHP Local File Inclusion) where applicable.
- OWASP Top 10 2021 A04 Insecure Design / A01 Broken Access Control; OWASP WSTG upload and file-inclusion tests.
- MITRE ATT&CK: T1105 Ingress Tool Transfer; T1190 Exploit Public-Facing Application; T1078 Valid Accounts where authenticated.
- Bugcrowd VRT: Unrestricted File Upload; Path Traversal; Local File Inclusion (confirm current VRT). CVSS 3.1 example for read-only traversal: `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N`; adjust for upload execution/impact.
- CVSS 3.1: score only the proven impact (read vs execute vs overwrite).

## Reporting
- `report_finding`: title (`Unrestricted file upload` / `Path traversal/LFI in <parameter> at <endpoint>`), severity, target/url, category, confidence, description (route, validation gap, reachable filesystem or execution), impact, reproduction (numbered steps with `trf_...` ids and marker filename), request/multipart/response redacted snippets, remediation (allowlist extension/MIME, store outside web root, random names, no execution, canonicalize paths and reject `..` after decoding, least privilege, auth on downloads), cvss, evidence_ids.
- State verified vs candidate explicitly; never include a real webshell or real secrets.
- List untested variants and whether the file was only stored vs actually executed/served.

## Hard rules
- Stay inside recorded scope/RoE; no out-of-scope targets, no scanning, no brute force, no testing against real users/files.
- GET/HEAD/OPTIONS first for read paths; uploads only to a disposable in-scope test location with operator approval; never upload a webshell or overwrite app files.
- Never fabricate status codes, evidence IDs, responses or roles; evidence must be reproducible from stored traffic.
- Redact secrets/PII/cookies/tokens; on WAF/rate-limit keep the rate low and try authorized one-variable WAF-aware bypass (waf-bypass.md) before recording a dead-end.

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
