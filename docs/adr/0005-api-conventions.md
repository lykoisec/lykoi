# 5. API conventions

Date: 2026-11-19

## Status

Accepted. The `runner` scope is partially superseded by [ADR 0006](0006-runner-tokens-per-connector.md): runner tokens are bound to a connector, not a source.

## Context

The portal, the CLI, the MCP server and the runners are all clients of one REST API (CLAUDE.md, ADR 0003). The API is the security boundary of Lykoi and its public contract, so its conventions must be fixed before endpoints multiply. CLAUDE.md also asks that public API changes go through the OpenAPI schema first.

## Decision

### Versioning

- Every resource lives under `/v1`. `/health` is the only route outside it, and the only one without authentication.
- Within `v1`, changes are additive: new endpoints, new optional fields. A breaking change means `/v2`.

### Authentication and permissions

- Clients send `Authorization: Bearer <token>`. Tokens start with `lykoi_`, followed by 32 random bytes in base64url.
- Lykoi stores only the SHA-256 hash of each token. Tokens are high-entropy, so a slow password hash adds nothing. The plain token is shown once, at creation.
- Each token has a kind (`user` or `runner`), an optional expiry, and a set of scopes:

  | Scope | Allows |
  | --- | --- |
  | `entities:read`, `findings:read`, `incidents:read`, `posture:read` | Reading data |
  | `incidents:write` | Changing incident status, merging and splitting entities |
  | `sources:read`, `sources:write` | Viewing and configuring sources, starting runs, uploading imports |
  | `tokens:admin` | Creating and revoking tokens |
  | `audit:read` | Reading the audit log |
  | `runner` | Only for runner tokens, which are bound to one connector ([ADR 0006](0006-runner-tokens-per-connector.md)): fetch jobs for that connector's sources and push their results |

- Response actions (v0.3) will add their own scopes. Reading never implies acting.
- A missing or invalid token gets `401`. A valid token without the scope gets `403`.
- The first admin token is created from the command line on the server (`python -m lykoi.api.admin create-token`), never through an unauthenticated endpoint.

### Audit

Every authenticated request is written to `audit_log`: time (UTC), token, method, route, resource ID, status and outcome. Request bodies and response data are not stored, because they can contain secrets or attacker-controlled text. Calls from the MCP server and from runners are audited like any other.

### Pagination, filtering and time

- Lists use cursor pagination: `?limit=` (default 50, maximum 500) and `?cursor=`. The response carries `items` and `next_cursor`. Cursors are opaque.
- Filters are query parameters named after fields (`?kind=host&severity=critical`).
- Times are UTC, in ISO 8601 with a `Z` suffix.

### Errors

Errors use RFC 9457 Problem Details (`application/problem+json`): `type`, `title`, `status`, `detail`, plus `errors` for validation failures. Error messages never echo back secrets or raw data from sources. Routes that are designed but not built yet answer `501` with a problem document, so the contract is visible before the implementation.

### Untrusted data

Any field that can contain text from a source (alert messages, hostnames, rule names, raw OCSF payloads) is marked in the schema with `x-lykoi-untrusted: true`. Clients must escape these fields, never render them as HTML, and the MCP server must label them as untrusted before giving them to a model.

### The OpenAPI schema

- The schema is generated from the FastAPI code (Pydantic models and routes), which keeps one source of truth.
- The generated schema is committed as `api/openapi.json`. A test fails when the code and the committed file differ, so every API change shows up in review as a diff of the contract. Regenerate it with `uv run python -m lykoi.api.openapi > api/openapi.json`.

## Consequences

- Every client, including Lykoi's own portal, gets exactly the access its token's scopes allow. There is no back door.
- Losing the database does not leak usable tokens, only hashes.
- A schema change cannot slip in unnoticed, at the cost of regenerating one file.
- Marking untrusted fields is manual work in the models, and reviewers have to check it.
