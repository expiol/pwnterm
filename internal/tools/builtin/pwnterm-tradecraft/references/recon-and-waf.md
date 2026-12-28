# WAF-Aware Reconnaissance & Progressive Surface Discovery

Load this reference when mapping a new external/internal target, encountering HTTP `403`/`429`/CAPTCHA/connection resets, choosing port or directory scan parameters, or fingerprinting WAF token filters.

## 1. Passive & Low-Noise WAF / CDN Fingerprinting First

Before launching any port scanner, crawler, or fuzzer, send 1–2 normal browser-like `GET`/`HEAD` requests with `http_request` and inspect:

- **Cloudflare**: `server: cloudflare`, `cf-ray`, `__cf_bm` / `cf_clearance` cookies, `403` Attention Required / Turnstile challenge.
- **Akamai / Kona**: `server: AkamaiGHost`, `akamai-grn`, `bm_sz` / `_abck` bot-manager cookies.
- **AWS WAF / CloudFront**: `x-amzn-waf-action`, `x-amz-cf-id`, `403` Request blocked by CloudFront.
- **Aliyun / Tencent / SafeLine (雷池) / Baidu**: `ali-swift-*`, `eagleid`, `acw_tc`, `eo-log-uuid`, SafeLine block HTML/JSON (`sl-session`), custom `405`/`493` block codes.
- **ModSecurity / Coraza / Nginx Lua WAF**: `403`/`406` on trivial `?test=../` or SQL keywords while normal query values return `200`/`404`.
- **Application Rate Limiters**: `X-RateLimit-Limit`, `X-RateLimit-Remaining`, `RateLimit-Reset`, `Retry-After`.

Record confirmed WAF/rate-limit rules with `memory_note(action="save", kind="constraint", text="...")` so subsequent turns and workers inherit the rate ceiling.

## 2. Four-Stage Progressive Port & Asset Discovery

Never open an engagement with `-p 1-65535` or `--min-rate 5000`. Snort/Suricata default rules alert at ~15 port probes/sec from one source IP, and cloud firewalls auto-blacklist aggressive sweepers within seconds.

- **Stage 0 — Passive & Application-Layer Extraction (`0` port-scan noise)**
  - Inspect the entry HTML, `js_recon` (frontend chunks, source maps, API base URLs, GraphQL endpoints), `/robots.txt`, `/sitemap.xml`, `/.well-known/security.txt`, and `/openapi.json` or `/swagger.json` (`sync_recon`).
  - Use passive subdomain/CT lookup (`subfinder -silent -d <domain>`) before resolving or probing hosts.
- **Stage 1 — Known Core Service Ports (`1–10 probes/sec`)**
  - Web/API targets: `80, 443, 8000, 8080, 8443, 3000, 5000, 8888, 9000`.
  - Infra/SSH check (only when infra is in scope): `22, 53, 3389`.
  - Example: `naabu -host <target> -p 80,443,8080,8443,3000,8000 -rate 20 -silent -json` or `nmap -sT -Pn -T2 --max-rate 15 -p 80,443,8080,8443 <target>`.
- **Stage 2 — Targeted Top 100 / Top 1000 (`rate-capped`)**
  - Trigger only when Stage 1 misses an expected backend or internal host.
  - Production / WAF external host: `10–30 pps` (`nmap -T2 --max-rate 25 --max-retries 1 --top-ports 100`).
  - Internal corporate network (non-fragile): `50–150 pps` (`nmap -T3 --max-rate 100 --top-ports 1000`).
  - Run `-sV` service fingerprinting **only** against confirmed open ports, never across closed ranges.
- **Stage 3 — Full `1-65535` Sweep (`Exception Only`)**
  - Allowed only on isolated internal lab/CTF hosts or when the operator/RoE explicitly requests full-port coverage and no IPS drop signal exists. Always bound `--max-rate` and `--max-retries 1`.

## 3. HTTP Header Hygiene & Rate Caps for Web Fuzzing

Default tool User-Agents (`sqlmap/*`, `nikto`, `gobuster`, `ffuf/*`, `python-requests/*`, `Go-http-client/*`) trigger instant WAF rules even on benign URLs.

- **Use realistic modern browser headers**:
  - `User-Agent`: current stable desktop Chrome/Firefox string matching common traffic.
  - Standard `Accept`, `Accept-Language`, and `Content-Type` headers matching the frontend's own fetch/XHR calls.
- **Calibrate non-existent baseline before any wordlist**:
  - Probe `GET /<random-12-char>` and `GET /api/<random-12-char>` first. Many SPAs return `200 OK` (`index.html`) for every unknown path; filter by status + body length/word count (`ffuf -fs <size>` or `-fw <words>`) before running a wordlist.
- **Recommended Web Rate Limits**:
  - **WAF-protected / high-security production**: `1–3 req/sec`, concurrency `-c 1..2` (`ffuf -rate 2 -t 2`, `nuclei -rl 3 -c 2 -tags <targeted-only>`).
  - **Standard production web/API**: `5–10 req/sec`, concurrency `2–5`, targeted small wordlists (`<= 500–2000` stack-relevant entries, never blind 200k recursive lists).
  - **Staging / dedicated test lab**: `20–50 req/sec` when RoE permits.

## 4. Detection Signals, Backoff & Batched WAF Token Matrix

Watch continuously for these 5 active defense signals:
1. **HTTP `429` or `Retry-After`** appearing on previously `200`/`404` endpoints.
2. **Uniform `403` / `406` / `503` challenge HTML** replacing application JSON errors.
3. **Sudden TCP `RST` or connection timeouts** on an otherwise live origin (source IP temporary ban).
4. **Tarpit latency** (responses jumping from `80ms` to `5s–15s` per probe).
5. **Deception / honeypot anomalies** (every port open, fake banners, absurdly exposed dummy secrets).

**Mandatory response**:
1. **Halt bulk scanning immediately** — never increase threads or retries against a block.
2. Verify whether normal benign `GET /` still succeeds (distinguish **payload rule hit** vs **IP ban**).
3. If IP-throttled: respect `Retry-After`, pause active scanning, switch to passive/JS/code analysis or notify the operator about pinning/rotating an egress proxy via `configure_runtime`.
4. If payload-filtered on a confirmed injection candidate: run **one low-rate batched token-sniff script** (`10–15` minimal probes spaced `0.5–1s` apart testing individual tokens like `'`, `"`, `AND`, `&&`, `OR`, `||`, `CASE WHEN`, `MID`, `0x61`) to learn exact allowed primitives instead of firing noisy automated tamper sprays.
