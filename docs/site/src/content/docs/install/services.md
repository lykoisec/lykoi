---
title: What runs
description: The services and Compose profiles of a Lykoi install.
sidebar:
  order: 2
---

Lykoi runs with Docker Compose from `deploy/docker-compose.yml`. Without a profile it starts
the core; profiles add the runners, a bundled Wazuh and the MCP server.

| Service | Profile | What it does |
| --- | --- | --- |
| `postgres` | | PostgreSQL 18, the only database |
| `migrate` | | Applies the database migrations, then exits |
| `api` | | The Lykoi API and the portal, on `127.0.0.1:8000` |
| `worker` | | Collects from Connect sources, parses imported files, schedules managed scans and correlates |
| `runner-trivy`, `runner-prowler`, `runner-nuclei` | `runners` | Run each scanner for its managed sources ([Runners](/sources/runners/)) |
| `runner-token-*` | `runners` | Keep a valid token for each runner, then exit |
| `wazuh-certs`, `wazuh-indexer-security` | `wazuh` | Make the bundled Wazuh's certificates and indexer users, then exit |
| `wazuh-indexer`, `wazuh-manager` | `wazuh` | A single-node Wazuh 4.14. Agents connect on TCP 1514 and 1515 |
| `wazuh-setup` | `wazuh` | Makes Lykoi's read-only users in Wazuh and the `Wazuh` source, then exits |
| `wazuh-dashboard` | `wazuh-dashboard` | Wazuh's own web interface, on `127.0.0.1:5601` |
| `demo` | `demo` | Loads the demo into an empty install, then exits ([Try the demo](/start/demo/)) |
| `mcp` | `mcp` | The MCP server over HTTP, on `127.0.0.1:8001` ([MCP server](/api/mcp/)) |

The `full` profile starts everything above except the demo and the Wazuh dashboard.

Ports are published on `127.0.0.1` only, except the Wazuh manager's agent ports. Runners
publish none. To reach Lykoi from other machines, put a TLS reverse proxy in front of it.

Lykoi never starts containers itself and never mounts the Docker socket.
