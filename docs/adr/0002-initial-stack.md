# 2. Initial stack

Date: 2026-11-19

## Status

Accepted

## Context

Lykoi connects existing open source security tools, normalises their data to OCSF, keeps an entity graph, correlates signals and serves everything through one API. It is built by one maintainer working part time, and it must start with `docker compose up` in under 10 minutes. It must also lead by example on security.

That gives the stack three constraints:

- **Few moving parts.** Every extra service is something to operate, secure, document and debug.
- **Fit with the ecosystem.** The sources Lykoi reads from (Prowler, OpenCTI and most security SDKs) are written in Python, and OCSF already has Python models.
- **Room to grow.** Each choice needs a known path to something bigger, without a rewrite.

## Decision

| Layer | MVP choice | Later | Why |
| --- | --- | --- | --- |
| Language | Python 3.12+ | Connectors in other languages via the API | The language of Prowler, OpenCTI and most security SDKs. Contributors from the security community already know it. |
| Data model | OCSF via `py-ocsf-models` | Own OCSF extensions | An open standard that Prowler already emits. No proprietary schema to maintain. |
| API | FastAPI + OpenAPI, scoped tokens, RBAC | GraphQL only if the portal needs it | Typed, documents itself, and the OpenAPI schema is the contract for every client. |
| Storage | PostgreSQL, events partitioned by date | ClickHouse for large volumes | One database for events, entities and jobs. ClickHouse scales better for analytics, but it is another service. |
| Entity graph | Entity and relationship tables in PostgreSQL | Apache AGE or Neo4j for attack paths | MVP queries are one or two hops, which plain tables handle well. |
| Jobs and queues | Task queue on PostgreSQL | NATS or Redpanda; Vector for raw logs | No broker to run until the volume needs one. |
| Correlation | Own rule engine in Python; Sigma via `pySigma` where it fits | Temporal and sequence rules, light ML scoring | Sigma is the format the community already writes. Our own engine covers cross-domain rules that Sigma does not express. |
| MCP | Official MCP Python SDK, calling the API | Actions with confirmation | Reuses the API's authentication, RBAC and audit, with no back door. |
| Portal | To be decided (React or SvelteKit) | | It is only an API client, so the choice can wait until portal work starts. Decided in [ADR 0007](0007-portal-stack.md): React. |
| Deploy | Docker Compose with demo data | Helm chart, signed images | Matches the "try it in 10 minutes" requirement. |

Tooling:

- **uv** manages Python versions, environments and dependencies. The repository is a uv workspace with one package per component, and `uv.lock` pins the whole dependency tree.
- **ruff** for lint and format, **mypy `--strict`** on every Python package, **pytest** for tests.
- **GitHub Actions** for CI, with actions pinned by commit SHA.

Package layout: each component in `CLAUDE.md` (`api/`, `core/`, `connectors/sdk/`, `connectors/wazuh/`, `mcp/`, `cli/`) is its own package with a `src/` layout. Imports live under one PEP 420 namespace: `lykoi.api`, `lykoi.core`, `lykoi.connectors.sdk`, `lykoi.connectors.wazuh`, `lykoi.mcp`, `lykoi.cli`. Distributions are named `lykoi-api`, `lykoi-core`, `lykoi-connector-sdk`, `lykoi-connector-<source>`, `lykoi-mcp` and `lykoi-cli`. Bare top-level names would not work: `mcp` would collide with the official MCP SDK, and `api`, `core` and `cli` are too generic to install next to other software.

New services (broker, cache, search engine) are added only when a measured need exists, through a new ADR.

## Consequences

- One language and one database to learn, run and secure in the MVP. The demo stays small.
- Python limits raw ingest throughput. The design targets (about 1,000 assets and 5 million events a day on one node) are expected to fit, and are to be validated. When they no longer fit, ClickHouse, a broker or Vector come in through their own ADRs.
- PostgreSQL tables are not a graph database. Multi-hop attack paths (Phase 3) will need Apache AGE or Neo4j.
- Third-party connectors can be published as separate `lykoi-connector-<source>` packages in the same namespace.
- The portal framework remains an open decision. [ADR 0007](0007-portal-stack.md) settles it.
