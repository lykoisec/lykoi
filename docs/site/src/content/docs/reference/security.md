---
title: Security model
description: What Lykoi protects, how, and what it leaves to you.
sidebar:
  order: 3
---

Lykoi holds a map of your estate and credentials to your security tools, so it is worth
attacking. This page says how it is built to resist that, and what it expects from you. To
report a vulnerability, follow
[SECURITY.md](https://github.com/lykoisec/lykoi/blob/main/SECURITY.md).

## One way in

- Every client uses the same API: the portal, the MCP server, the runners and your scripts.
  None of them reads the database directly.
- Every call needs a token, except `/health`. Each token holds only the
  [scopes](/reference/scopes/) given to it, and reading never implies changing.
- Lykoi stores only a SHA-256 hash of each token. The first token is made on the server, from
  the command line.
- The portal keeps a session cookie, not the token: `httpOnly`, `Secure`, `SameSite=Strict`,
  with an idle and a total limit. Changes also need the `Lykoi-CSRF` header
  ([Authentication](/api/authentication/)).
- Every call is in the audit log, without its body.

## Credentials to your tools

- Source credentials are encrypted in the database with `LYKOI_SECRET_KEY`, which lives in
  `deploy/.env`, outside the database. The API never returns them.
- Lykoi asks for read-only access everywhere: read-only [Wazuh](/sources/wazuh/) users, and
  for AWS the managed policies `SecurityAudit` and `ViewOnlyAccess`.
- Cloud credentials for the Prowler runner come from where it runs, such as an instance role,
  and are never stored in Lykoi ([Runners](/sources/runners/)).
- Errors and logs say which setting is wrong, never its value.

## Runners

- A runner holds a token bound to one connector. It can fetch that connector's jobs and push
  their results, and nothing else.
- Lykoi never starts containers and never mounts the Docker socket. Targets that start with
  `-` are refused, so a target cannot become an option of the scanner.

## Text from your tools is untrusted

Alert messages, host names, package names and rule titles can be written by an attacker. Lykoi
treats them as data:

- the API marks those fields with `x-lykoi-untrusted`;
- the portal shows them as text, never as HTML, under a strict Content-Security-Policy;
- the MCP server is read-only, and wraps them as untrusted before a model sees them
  ([MCP server](/api/mcp/)).

## Containers and releases

- Lykoi's own containers (API, worker, runners, MCP server) run as a non-root user, with a
  read-only file system, no Linux capabilities and `no-new-privileges`.
- The API listens on `127.0.0.1` only. To reach it from other machines, put a TLS reverse proxy
  in front ([Requirements](/install/requirements/)).
- Release images are built in GitHub Actions, carry an SBOM and build provenance, and are signed
  with cosign. [Run a release](/install/release/) shows how to verify them.
- Every dependency is pinned to an exact version, and base images to a digest.

## Your data stays with you

Lykoi runs in your environment and sends no telemetry. It only calls out for what you turn on:
the tools you connect and what the runners scan, `ghcr.io` for images and Trivy's database, and
the threat intelligence feeds ([Requirements](/install/requirements/#network)). Old data is removed on a schedule
([Findings and problems](/concepts/findings/)).

## What is up to you

- Keep `deploy/.env` private, and back up `LYKOI_SECRET_KEY`: without it, stored credentials
  cannot be read.
- Give each client its own token, with the fewest scopes and an expiry.
- Put TLS in front of Lykoi before anyone reaches it over a network.
- Keep Lykoi updated.
