# 8. Portal sessions

Date: 2026-11-20

## Status

Accepted. Extends the authentication in [ADR 0005](0005-api-conventions.md).

## Context

The portal signs in with an API token, like every other client (ADR 0005). A browser has no good place to keep that token:

- `localStorage` or `sessionStorage` is readable by any script on the page, so one cross-site scripting bug leaks a long-lived token. Lykoi renders attacker-written text from logs, so we assume such a bug will be tried.
- Memory only is safe, but the user pastes the token again after every reload.

The portal is served from the same origin as the API ([ADR 0007](0007-portal-stack.md)), so a cookie works without CORS.

## Decision

### Exchange the token once for a session cookie

- `POST /v1/sessions` takes a user token in the JSON body and, if it is valid, answers `201` with the caller's identity (the same body as `GET /v1/me`) and sets a cookie:
  `lykoi_session=<random>; HttpOnly; Secure; SameSite=Strict; Path=/v1`.
- The cookie value is 32 random bytes. Only its SHA-256 hash is stored, in `api_sessions`, linked to the token.
- The page never keeps the token: it sends it once and forgets it.
- Runner tokens cannot open sessions (`403`). There are no user accounts (portal spec D12): a session acts with exactly its token's scopes.
- `DELETE /v1/sessions/current` signs out: it revokes the session and clears the cookie.

### Using a session

- Every `/v1` route accepts either `Authorization: Bearer lykoi_…` or the session cookie. If both are sent, the bearer token wins. Scopes, permission checks and the audit log are the same; the audit entry records the session's token.
- A session ends at the first of: 2 hours without use, 12 hours after sign-in, sign-out, or its token being revoked or expiring. Both limits are settings (`LYKOI_SESSION_IDLE_MINUTES`, `LYKOI_SESSION_MAX_HOURS`).
- `GET /v1/me` reports the token's name and expiry and, with a cookie, when the session ends (gap G17), so the portal can warn before it does.

### Cross-site request forgery

`SameSite=Strict` already keeps the cookie off requests started by other sites. As a second layer, every request authenticated by the cookie with a method other than `GET`, `HEAD` or `OPTIONS`, and every `POST /v1/sessions`, must carry the header `Lykoi-CSRF: 1`. A cross-site form cannot set a custom header, and a cross-site script cannot send one without a CORS preflight, which the API never allows. Requests with a bearer token do not need it.

### Plain HTTP

`Secure` cookies are only sent over HTTPS or to `localhost`. A deployment reached over plain HTTP on another host must either put TLS in front (recommended) or set `LYKOI_SESSION_COOKIE_SECURE=false`, which the documentation will flag as unsafe outside a lab.

## Consequences

- A script injected into the portal can act as the user while the page is open, but cannot read or steal the token or the session.
- One new table, `api_sessions`. Expired rows are removed when new sessions are created.
- The portal's API client must send `Lykoi-CSRF: 1` on writes and `credentials: "same-origin"` on every call.
- Sessions are not shown in the portal yet. Revoking a token ends all of its sessions.
