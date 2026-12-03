---
title: Requirements
description: What a machine needs to run Lykoi, measured with the demo.
sidebar:
  order: 1
---

## Software

- Docker with Compose (`docker compose`).
- `openssl`, to generate secrets, and `git`, to get the files.
- An amd64 or arm64 machine: release images are built for both.

Lykoi has been run on Docker Desktop for macOS and on a Linux virtual machine.

## Memory and disk

Measured with the demo loaded (46 hosts, more than 10,000 findings) on Docker Desktop:

| Part | Memory | Disk |
| --- | --- | --- |
| Lykoi itself: PostgreSQL, the API and the worker | about 230 MB | 107 MB of data |
| Images, downloaded or built the first time | | about 1.5 GB |

Data grows with the estate, not with time: retention removes what no longer matters
([Configuration](/install/configuration/#retention)).

Add what you start next to it:

- **Runners:** each scan is a process of its tool. Prowler takes the most memory, which is why
  it runs two scans at once by default and Trivy and Nuclei three.
- **Bundled Wazuh:** about 3 GB of memory more. With vulnerability detection on, Docker
  needs about 30 GB free while Wazuh first unpacks its CVE database, and about 16 GB after
  ([Bundled Wazuh](/install/bundled-wazuh/)).

## Network

**Inbound:** nothing by default. The API and the portal listen on `127.0.0.1:8000`. With the
bundled Wazuh, agents connect on TCP 1514 and 1515.

**Outbound,** only for what you turn on:

- the registry of the images, `ghcr.io`, for a release and for Trivy's vulnerability database;
- the tools you connect: your Wazuh, the registries Trivy scans, the targets Nuclei scans,
  the AWS APIs Prowler reads;
- the threat intelligence feeds: CISA, FIRST and abuse.ch.

Lykoi sends no telemetry.

## Reaching Lykoi from other machines

Put a reverse proxy with TLS in front of `127.0.0.1:8000`, and of `127.0.0.1:8001` if you run
the MCP server over HTTP. The portal's session cookie is only sent over HTTPS
(`LYKOI_SESSION_COOKIE_SECURE`).

Use TLS 1.3. A proxy built with OpenSSL 3.5 or later also offers the hybrid post-quantum key
exchange `X25519MLKEM768` by default, as Lykoi's own images do for the connections they make.
