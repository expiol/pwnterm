# /remote Session and Login Persistence

PwnTerm's `/remote` Web console uses a signed session cookie, not a long-lived
bearer token in browser storage.

## How it works

1. `POST /api/v1/auth/login` with the daemon token (or a hub username/password)
   returns `Set-Cookie: ap_session=...; HttpOnly; Secure; SameSite=...`.
2. The cookie value is `<expiry-unix>.<hmac-sha256>` signed with the daemon's
   `cookieSecret`.
3. `withAuth` accepts the cookie until its absolute expiry. The default
   `sessionTTL` is 12 hours from login.
4. There is **no idle timeout** and **no sliding renewal**: activity does not
   extend the 12-hour expiry. CSRF tokens are derived from the current cookie.

## Why a login can be lost after a short time

If `PWNTERM_COOKIE_SECRET_HEX` is not set, the daemon generates a random cookie
secret on each start. Every daemon restart (including an update or a manual
`systemctl restart`) then invalidates all existing `ap_session` cookies, even
though the 12-hour TTL has not elapsed.

The self-hosted server now persists a 32-byte secret in
`/root/.pwnterm/cookie-secret.hex` (mode 0600) and exports it from the daemon
run script:

```bash
export PWNTERM_COOKIE_SECRET_HEX="$(cat /root/.pwnterm/cookie-secret.hex)"
```

After that change, a session cookie was verified to remain authenticated across
a daemon restart. Existing sessions from before the change still need one fresh
login; future restarts/updates keep the cookie valid until its 12-hour expiry.

## Operational notes

- Do not print or commit the cookie secret.
- Rotating the secret intentionally invalidates all sessions.
- Auto-update already carries the current secret into its hot restart via
  `PWNTERM_COOKIE_SECRET_HEX`; the persisted file covers full service restarts.
- If a longer-lived or activity-renewed login is desired, add sliding renewal or
  increase `sessionTTL` in a later patch; this is intentionally not enabled by
  default.
