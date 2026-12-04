---
title: Authentication
description: How to get a token, send it, limit what it can do, and revoke it.
sidebar:
  order: 1
---

Every client of Lykoi uses the same API with the same kind of token: the portal, the MCP
server, the runners and your scripts. There is no other way in
([ADR 0005](https://github.com/lykoisec/lykoi/blob/main/docs/adr/0005-api-conventions.md)).

## Tokens

A token looks like `lykoi_` followed by 43 characters. Lykoi stores only its SHA-256 hash, so
it shows the token once, when it is created, and never again. Lost tokens are revoked and
replaced, not recovered.

Each token has:

- a **name**, to tell tokens apart in the portal and in the audit log;
- a set of **scopes**, which decide what it can do ([Token scopes](/reference/scopes/));
- an optional **expiry**, after which it stops working.

### The first token

The first token is made on the server, from the command line. No route creates a token
without one:

```sh
docker compose -f deploy/docker-compose.yml --env-file deploy/.env exec api \
  python -m lykoi.api.admin create-token "first admin"
```

Without scopes after the name, the token gets every scope a person can hold. To limit it,
list them:

```sh
docker compose -f deploy/docker-compose.yml --env-file deploy/.env exec api \
  python -m lykoi.api.admin create-token "nightly report" findings:read posture:read
```

`--mcp` instead of scopes makes the read-only token the [MCP server](/api/mcp/) needs.

### More tokens

With a token that holds `tokens:admin`, open **Settings**, then **Tokens**, in the portal, or
call the API:

```sh
curl -X POST http://127.0.0.1:8000/v1/tokens \
  -H "Authorization: Bearer $LYKOI_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"name": "SOAR", "scopes": ["incidents:read", "incidents:write"], "expires_at": "2027-03-01T00:00:00Z"}'
```

The response carries the new token in `token`. Store it now.

The portal offers three presets:

| Preset | Scopes |
| --- | --- |
| Read-only | `entities:read`, `findings:read`, `incidents:read`, `posture:read`, `sources:read` |
| Analyst | Read-only, plus `incidents:write` |
| Admin | Every scope a person can hold |

Give each client its own token with the fewest scopes it needs. An agent through MCP needs
Read-only.

## Send the token

Send it in the `Authorization` header:

```sh
curl http://127.0.0.1:8000/v1/incidents -H "Authorization: Bearer $LYKOI_TOKEN"
```

- No token, or one that is unknown, revoked or expired: `401`.
- A valid token without the scope the route asks for: `403`, and the error says which scope.

`GET /v1/me` answers with the token's name, kind, scopes and expiry, and with a session, when
it ends. It is a quick way to check a token. In the portal, **Settings**, then **Your access**,
shows the same.

## Portal sessions

The portal does not keep your token. When you sign in, it exchanges the token once for a
session cookie, and forgets the token
([ADR 0008](https://github.com/lykoisec/lykoi/blob/main/docs/adr/0008-portal-sessions.md)):

- The cookie is `httpOnly`, `Secure` and `SameSite=Strict`.
- A session ends after 120 minutes without use, and 12 hours after sign-in at most. Both
  can be changed in [Configuration](/install/configuration/).
- Requests that change something must also send the `Lykoi-CSRF: 1` header. The portal does
  it for you.
- A session has the scopes of the token it came from. Revoking the token ends its sessions.

Scripts and agents use the token directly. They do not need a session.

## Revoke a token

In the portal, open **Settings**, then **Tokens**, and revoke it there. Or call
`DELETE /v1/tokens/{token_id}`. Either way it stops working at once.

From the server, without a working token:

```sh
docker compose -f deploy/docker-compose.yml --env-file deploy/.env exec api \
  python -m lykoi.api.admin revoke-token <token-id>
```

## Runner tokens

Each [runner](/sources/runners/) has its own token, made at install and written to a file
only that runner reads. It holds the `runner` scope, is bound to one connector, and cannot
sign in to the portal or read data
([ADR 0006](https://github.com/lykoisec/lykoi/blob/main/docs/adr/0006-runner-tokens-per-connector.md)).
[Runners](/sources/runners/) shows how to replace one.

## Audit

Every call to `/v1` is recorded: when, which token, the client's address, the method and
route, the resource, the status and whether it was allowed or denied. Request and response bodies are not, because
they can hold secrets or attacker-written text. Read the log in **Settings**, then **Audit log**,
or with `GET /v1/audit` and the `audit:read` scope.
