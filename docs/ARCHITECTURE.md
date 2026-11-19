# Architecture

Lykoi reads from the security tools you already run, normalises what they know, connects it in an entity graph, and serves correlated context through one API. Existing tools are **sources**, never dependencies: Lykoi reads from their APIs and never replaces them.

## Layers

```
Clients    Web portal | Agents via MCP | lykoi CLI
              ↑
API        REST API: authentication, RBAC, audit
              ↑
Core       Entity graph | Correlation and risk | Enrichment
              ↑
Storage    PostgreSQL (ClickHouse when volume requires it)
              ↑
Ingest     Connectors + normalisation to OCSF
              ↑
Sources    Wazuh | Prowler | Trivy / Nuclei | OpenCTI   (existing tools)
```

The portal, the MCP server and the CLI use exactly the same API, with the same authentication, RBAC and audit trail.

## Components

### Connectors (`connectors/`)

One independent Python package per source, all implementing the common interface from `connectors/sdk`:

- `collect()`: read from the source's API (alerts, findings, vulnerabilities, inventory, intel).
- `normalize()`: map each record to the matching OCSF class using `py-ocsf-models`.
- `entities()`: extract entities (host, IP, user, cloud resource, service) and relationships.

Connectors are read-only. Response actions live behind a separate, explicitly permissioned interface (see "Response actions").

### Data model

- **Events and findings** are stored as OCSF records in PostgreSQL, partitioned by date, with retention configurable per type.
- **Entities** (host, IP, user, cloud resource, service) and **relationships** live in PostgreSQL tables. Entity resolution merges the same asset seen by different sources (for example a Wazuh agent, an EC2 instance from Prowler and a container image from Trivy).
- MVP graph queries are one or two hops. Apache AGE or Neo4j come later, for attack paths.

### Core (`core/`)

- **Correlation:** a rule engine in Python that groups signals from different domains into incidents. Sigma rules via `pySigma` where they fit.
- **Risk score:** per asset and per domain, always explainable (which signal adds what).
- **Enrichment:** IPs, domains and hashes checked against OpenCTI.

### API (`api/`)

FastAPI with an OpenAPI schema, scoped tokens and RBAC from day one. Every call is audited, including calls made by agents through MCP.

### MCP server (`mcp/`)

Built with the official MCP Python SDK as a client of the API. Read-only tools in the MVP: search entities, asset context, incidents, posture. Everything returned is marked as untrusted data, because it can contain text written by an attacker.

### CLI (`cli/`) and portal (`portal/`)

Both are API clients. The portal follows `DESIGN.md`.

## Response actions (v0.3)

Lykoi decides, approves, records and orders actions, then executes them through the right tool:

| Action | Executed via | Reversible |
| --- | --- | --- |
| Isolate host | Wazuh Active Response | Yes, with expiry |
| Block IP | Wazuh Active Response or firewall | Yes, with expiry |
| Kill process | Velociraptor | No |
| Collect evidence | Velociraptor | Not applicable (read-only) |
| Disable user | AD, Entra or Keycloak | Yes |

Design rules: typed actions with parameters, never a shell or free text; separate read and act permissions; second-person approval for destructive actions; dry-run, expiry and undo where possible; full audit; agents propose, humans confirm.

## Non-functional targets

These are design targets to validate with early users, not measurements.

| Area | Target |
| --- | --- |
| Install | `docker compose up` with demo data in under 10 minutes |
| Initial scale | Up to 1,000 assets and about 5 million events a day on one modest node |
| Security | TLS everywhere, secrets outside code, RBAC from day one, audit of every call |
| Data | Configurable retention per type; nothing leaves the user's environment (no telemetry by default) |
| Extensibility | Documented connector SDK; a new connector in under ~300 lines |
| Quality | Recorded-data tests per connector; CI with SAST, dependency audit and image signing |
| Licence | AGPL-3.0-or-later, SPDX headers, CLA for external contributions |

## Decisions

Architecture decisions are recorded as ADRs in `docs/adr/` (`0001-title.md`), with context, decision and consequences.
