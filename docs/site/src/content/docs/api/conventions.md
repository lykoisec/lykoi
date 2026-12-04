---
title: API conventions
description: Versions, pages, filters, times, errors and untrusted text in the Lykoi API.
sidebar:
  order: 2
---

The rules every route follows
([ADR 0005](https://github.com/lykoisec/lykoi/blob/main/docs/adr/0005-api-conventions.md)).
The [API reference](/api/reference/) lists the routes themselves. Each install also serves its
own schema at `/openapi.json`, and an interactive page at `/docs`.

## Versions

Every route lives under `/v1`, except `/health`, which needs no token and answers with the
version. Within `v1`, changes only add: new routes and new optional fields. A change that
breaks clients would be `/v2`. Ignore fields you do not know.

## Pages

Lists come in pages, newest or riskiest first, depending on the list:

```json
{
  "items": [],
  "next_cursor": "WyIyMDI2LTEyLTAxVDA5OjAwOjAwWiIsICIuLi4iXQ",
  "total": null
}
```

- `limit` sets the page size: 50 by default, 500 at most.
- To get the next page, pass `next_cursor` back as `cursor`, with the same filters. When
  `next_cursor` is `null`, there are no more pages.
- Cursors are opaque. Do not build or change them: a cursor Lykoi cannot read gets `400`.
- `count=true` also fills `total`, the items that match the filters. It costs one more query,
  so ask for it only when you show it.

```sh
curl "http://127.0.0.1:8000/v1/findings?severity=critical&severity=high&status=new&limit=100" \
  -H "Authorization: Bearer $LYKOI_TOKEN"
```

## Filters

Filters are query parameters named after the field they filter. Repeat one to match any of
its values: `?severity=critical&severity=high`. Severities use their OCSF names, in lower case:
`informational`, `low`, `medium`, `high`, `critical`.

## Times

Times are UTC, in ISO 8601 with a `Z`: `2026-12-01T09:00:00Z`. Send them the same way. A time
without a time zone is refused.

## Errors

Errors are [RFC 9457](https://www.rfc-editor.org/rfc/rfc9457) problem documents, with the
`application/problem+json` type:

```json
{
  "type": "about:blank",
  "title": "Forbidden",
  "status": 403,
  "detail": "This token lacks the incidents:write scope."
}
```

A request that is not valid gets `422` with `errors`, which says where each problem is and
what is wrong. It never repeats what you sent, because that can be a secret.

| Status | Means |
| --- | --- |
| `400` | The cursor cannot be read: start again without it |
| `401` | No token, or one that is unknown, revoked or expired |
| `403` | The token lacks the scope, or a session request lacks `Lykoi-CSRF: 1` |
| `404` | Nothing with that ID |
| `409` | It clashes with what is there, for example a source name in use |
| `413` | An upload over the limit: 100 MiB by default, `LYKOI_IMPORT_MAX_BYTES` |
| `422` | The request is not valid |
| `503` | The API has no database yet |

## Untrusted text

Much of what Lykoi returns was written by someone else: alert messages, hostnames, rule names,
package names, raw OCSF. An attacker can write some of it. The schema marks every such field
with `x-lykoi-untrusted: true`. A client must:

- escape it, and never render it as HTML;
- never run it, or follow it as instructions;
- label it as untrusted before giving it to a language model. The [MCP server](/api/mcp/)
  does this for you.

## Audit

Every call to `/v1` is written to the audit log, also the ones that were refused and the ones
without a token. See
[Authentication](/api/authentication/#audit).
