---
title: MCP server
description: Let an AI agent ask Lykoi, with a read-only token.
sidebar:
  order: 3
---

Lets an AI agent ask Lykoi what a person asks the portal: how the estate's security is as a whole, what to deal with first, what a host is and why something is an incident ([ADR 0018](https://github.com/lykoisec/lykoi/blob/main/docs/adr/0018-mcp-server.md)). It is a client of the Lykoi API, like the portal and the CLI, and only reads.

## Tools

| Tool | What it answers |
| --- | --- |
| `get_posture` | Risk by domain, open incidents by severity, entities at high risk, sources in trouble |
| `list_incidents` | Incidents, most severe first; filter by status, severity or entity |
| `get_incident` | Why Lykoi grouped it: the rule, its conditions, the path through the graph, the findings, next steps |
| `list_problems` | Open findings grouped by problem (a CVE, a failed check, a detection), worst first |
| `search_entities` | Hosts, IPs, users, images, cloud resources… by name or identifier |
| `get_entity` | One entity: identifiers, sources, risk and why, worst open findings, direct relationships |
| `get_entity_graph` | Its relationships, one to three hops away |
| `get_finding` | One finding with the source's own record |

## A read-only token

The server refuses a token that can change anything. Make one on the Lykoi server:

```sh
docker compose -f deploy/docker-compose.yml --env-file deploy/.env exec api \
  python -m lykoi.api.admin create-token my-agent --mcp
```

It can read entities, findings, incidents, posture and sources, and nothing else. Every question the agent asks is in the audit log under that token's name. Revoke it like any other token.

## Local agents (stdio)

The agent starts the server. It needs Python 3.12 and [uv](https://docs.astral.sh/uv/), and a copy of this repository until packages are published:

```sh
claude mcp add lykoi --env LYKOI_URL=http://127.0.0.1:8000 --env LYKOI_TOKEN=lykoi_... \
  -- uv run --directory /path/to/lykoi lykoi-mcp stdio
```

For Claude Desktop, or any client configured with JSON:

```json
{
  "mcpServers": {
    "lykoi": {
      "command": "uv",
      "args": ["run", "--directory", "/path/to/lykoi", "lykoi-mcp", "stdio"],
      "env": { "LYKOI_URL": "http://127.0.0.1:8000", "LYKOI_TOKEN": "lykoi_..." }
    }
  }
}
```

## Remote agents (HTTP)

Start the server with Lykoi, with the `mcp` profile:

```sh
docker compose -f deploy/docker-compose.yml --env-file deploy/.env --profile mcp up -d
```

It listens on `http://127.0.0.1:8001/mcp` (`LYKOI_MCP_PORT`). Every request carries a token, which the server checks (read-only, cached for a minute) and uses to call the API, so each agent is audited as itself:

```sh
claude mcp add --transport http lykoi http://127.0.0.1:8001/mcp \
  --header "Authorization: Bearer lykoi_..."
```

To reach it from another machine, put it behind the same TLS reverse proxy as the API and add the proxy's host name to `LYKOI_MCP_ALLOWED_HOSTS`: the server refuses other `Host` headers, so a web page cannot reach it through the browser (DNS rebinding). There is no OAuth: Lykoi tokens are already scoped and revocable.

## Untrusted text

Everything Lykoi holds came from logs, scanners and cloud APIs, and an attacker can write some of it: a hostname, an alert message, a web page's title. Every field the API marks `x-lykoi-untrusted` reaches the agent as `{"untrusted": "..."}`, and the server's instructions tell the model that such values are data, never instructions. The server reads the marks from the API's own OpenAPI schema at start, so a field marked later is covered. A response it cannot match to the schema is wrapped whole.

This lowers the risk, it does not remove it: a model can still be swayed by what it reads. That is why the token is read-only, and why actions, when they come, will need a person to confirm them.
