---
title: Tokens and audit log
description: Create and revoke tokens in the portal, and read who did what.
sidebar:
  order: 6
---

**Settings** has three tabs. You see the ones your token's scopes allow.

## Tokens

With `tokens:admin`, **Tokens** lists every token by name, access, expiry and last use. Only
the first characters of each token are shown. **Revoke** stops one at once.

**Create a token** asks for a name, an access preset and an optional expiry:

![Creating a token: a name, the Read-only, Analyst, Admin or Custom access, and the scopes it gets](../../../assets/portal/newtoken.png)

The new token is shown once. Copy it before leaving the page.
[Authentication](/api/authentication/) explains the presets and scopes.

## Audit log

With `audit:read`, **Audit log** shows every API call: from the portal, scripts, agents
through MCP and the runners. Filter it by token, outcome and period.

![The audit log: time, token, method, route, resource, status and outcome of each call](../../../assets/portal/audit.png)

It records who called what and with what result, never what was sent or answered, because that
can hold secrets or attacker-written text.

## Your access

**Your access** shows the token you signed in with: its kind, scopes and expiry, when your
session ends, and the Lykoi version.
