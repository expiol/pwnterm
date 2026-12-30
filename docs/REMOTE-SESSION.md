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
4. There is **no idle timeout**. Since v3.11.1 there is **sliding renewal**: an
   authenticated request that finds less than 3 hours remaining reissues the
   session for another 12 hours. Idle sessions still expire at their absolute
   expiry. CSRF tokens are derived from the current cookie, so a renewed cookie
   changes the CSRF token; the Web UI refreshes it on the next 403 retry.

## Why a login can be lost after a short time

Before v3.11.1, if `PWNTERM_COOKIE_SECRET_HEX` was not set the daemon generated
a random cookie secret on each start. Every daemon restart (including an update
or a manual `systemctl restart`) then invalidated all existing `ap_session`
cookies, even though the 12-hour TTL had not elapsed.

The self-hosted server now persists a 32-byte secret in
`/root/.pwnterm/cookie-secret.hex` (mode 0600) and exports it from the daemon
run script:

```bash
export PWNTERM_COOKIE_SECRET_HEX="$(cat /root/.pwnterm/cookie-secret.hex)"
```

The daemon now also persists `~/.pwnterm/cookie-secret.hex` (mode 0600) by
default, so this works without a server-specific environment variable.
`PWNTERM_COOKIE_SECRET_HEX` still takes precedence when set. After the change, a
session cookie was verified to remain authenticated across a daemon restart.

## Operational notes

- Do not print or commit the cookie secret.
- Rotating the secret intentionally invalidates all sessions.
- Auto-update already carries the current secret into its hot restart via
  `PWNTERM_COOKIE_SECRET_HEX`; the persisted file covers full service restarts.
- The renewal window is 3 hours; a session that is idle for the full 12 hours
  still expires and requires a fresh login.
