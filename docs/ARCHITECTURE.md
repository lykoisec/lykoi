# Architecture

Lykoi gets data from security tools, normalises what they know, connects it in an entity graph, and serves correlated context through one API. Existing tools are **sources**, never dependencies, and Lykoi never replaces them. It reads the tools you already run, accepts results you push, and can run the scanners for you ([ADR 0003](adr/0003-ingest-modes-and-managed-runners.md)).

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
Ingest     Connect (read APIs) | Import (pushed results) + normalisation to OCSF
              ↑                        ↑
Sources    Wazuh | OpenCTI        Runners: Prowler | Trivy | Nuclei   (managed by Lykoi, or your own scans)
```

The portal, the MCP server, the CLI and the runners use exactly the same API, with the same authentication, RBAC and audit trail.

## Components

### Ingest modes

| Mode | How data arrives | Tools |
| --- | --- | --- |
| Connect | Lykoi reads the tool's API | Wazuh, OpenCTI, Prowler App, DefectDojo |
| Import | Results files pushed to the Lykoi API (CLI, CI, upload) | Prowler, Trivy, Nuclei |
| Managed | A Lykoi runner executes the scanner and imports the results | Prowler, Trivy, Nuclei |

All three produce the same raw records. The core never knows which mode a record came from.

### Connectors (`connectors/`)

One independent Python package per source, all implementing the common interface from `connectors/sdk`:

- `collect()`: read from the source's API (alerts, findings, vulnerabilities, inventory, intel). Connect mode only.
- A parser for results files. Import and Managed modes.
- `normalize()`: map each record to the matching OCSF class using `py-ocsf-models`.
- `entities()`: extract entities (host, IP, user, cloud resource, service) and relationships.
- Optional: `links()`, pages of the tool itself about an entity, which the portal opens in a new tab and never embeds ("See in Wazuh"); and `enrolment()`, the commands that add a machine to a tool with agents, served only to tokens that may change sources ([ADR 0020](adr/0020-bundled-wazuh.md)).

Connectors are read-only. Response actions live behind a separate, explicitly permissioned interface (see "Response actions").

### Ingest and the worker (`core/`)

- Connectors are discovered through the `lykoi.connectors` Python entry point, so the core never imports one.
- The **worker** (`python -m lykoi.core.worker`) queues a collection for each enabled Connect source when it is due, claims jobs from the PostgreSQL queue with `SKIP LOCKED`, and records each run's outcome and summary on the source. A collection reads from the start of the last successful one, minus a five-minute overlap. Between collections, a connector with a live pass (Wazuh: new alerts every 30 seconds) gets a short `live` job that reads only new events and correlates them at once ([ADR 0021](adr/0021-collection-cadence.md)).
- **Ingest** resolves each record's entities (ADR 0004), stores relationships, and stores findings deduplicated per source by their OCSF `finding_info.uid`, linked to the entities with their role. A record that fails to map is skipped and counted; it never stops a sync.
- Source credentials are encrypted at rest with `LYKOI_SECRET_KEY` and never returned by the API.

### Runners (`runners/`)

One container per scanner, built on the tool's upstream image with a pinned version. A runner is an API client with its own scoped token, created at install and bound to its connector ([ADR 0006](adr/0006-runner-tokens-per-connector.md)): it polls the PostgreSQL task queue for jobs, runs the tool with typed parameters, and pushes the results through the Import endpoint. Lykoi never starts containers itself and never gets the Docker socket. Runners are deployed with Docker Compose now, and as Kubernetes CronJobs with the Helm chart later. Cloud credentials are ambient where possible (instance profile, workload identity); otherwise read-only, encrypted, and handed only to the runner that needs them.

### Data model

Defined in [ADR 0004](adr/0004-entity-model-and-resolution.md) and [ADR 0015](adr/0015-context-graph.md). The schema lives in `core/` (SQLAlchemy models and Alembic migrations).

- **Entities** have one of sixteen kinds, so cloud, machines, web and identity meet in one graph: `host`, `workload`, `container_image`, `service`, `web_app`, `domain`, `ip`, `network`, `data_store`, `user`, `group`, `role`, `policy`, `file`, `cloud_account` and `cloud_resource`. Sources report everything they see, not only what has findings. They name entities with identifiers, each **strong** (an AWS instance ID, an ARN, an image digest, a Wazuh agent) or **weak** (a hostname, a MAC, a user name); some names are strong only on the kind they name (an FQDN on a `domain`). Private addresses are identified within their network.
- **Resolution** merges two entities only when they share a strong identifier. Weak identifiers never merge: they are searchable and produce suggestions. A reference by image name alone is a placeholder that a later reference with the digest adopts. Every merge and adoption is recorded and can be undone, and analysts can merge or split by hand.
- **Relationships** are typed, directed and time-bound, from a fixed table of kinds and valid pairs: placement (`belongs_to`, `in_network`, `part_of`, `runs_on`), network (`has_ip`, `exposes`, `resolves_to`, `routes_to`, `served_by`, `protected_by`, `connected_to`), identity (`runs_as`, `member_of`, `has_role`, `can_assume`, `has_policy`, `logged_into`) and content (`runs_image`, `has_file`).
- **Findings** are OCSF records in a table partitioned by month, linked to entities with a role, and deduplicated per source. Each one also carries a **problem key**, derived from the OCSF record without knowing the connector: the CVE for vulnerabilities (shared across sources), the standard and check for compliance findings, the rule (`finding_info.analytic`) for detections. The API lists findings grouped by problem, so one CVE on seven hosts is one row. The rules, their limits and how to change them safely are in [ADR 0009](adr/0009-finding-problems.md).
- **Incidents** group findings across sources, with their explanation. **Risk** is the sum of stored contributions per entity and domain, so every score can be explained.
- Graph queries walk up to three hops over plain tables. Apache AGE or Neo4j come later, if attack paths outgrow that.

### Core (`core/`)

- **Correlation:** typed Python rules over OCSF (ATT&CK techniques, severities, roles) and the graph, never over one tool's rule numbers, grouping signals from different domains into incidents with a stored explanation ([ADR 0010](adr/0010-correlation-and-risk.md)). Two kinds:
  - *Sequences of events*: access after brute force, made worse by persistence, a vulnerable host, or an address a threat feed lists; a login from a listed address on its own.
  - *Paths in the graph*: an exploited vulnerability (CISA KEV) on something the internet reaches, directly or in the image it runs; an account without MFA that reaches administrator rights through a group or a role; something the internet reaches that runs as a role with administrator rights. They read relationships and the facts connectors publish on entities (`mfa`, `privileged`), store the path in the explanation, and resolve when the path no longer exists. Their findings come from the entities on the path, whichever source reported them: the agent's CVE on the server and the same CVE a scan saw on its web app from outside; the cloud's view of what exposes it and of the role's rights. Unrelated findings on the same entity stay out.
- **Risk score:** 0 to 100 per entity, higher is worse, capped per domain and always explainable (which problem or incident adds what). State findings a collection no longer sees are resolved, and incidents resolve when what they rest on is gone ([ADR 0010](adr/0010-correlation-and-risk.md)).
- **Imported files:** the API stores uploads (gzip accepted) in PostgreSQL in chunks, in an unlogged table, until the worker spools and parses them; an S3 store can replace it behind the same interface. A file is the whole state of the entities it names, so it resolves only their findings ([ADR 0011](adr/0011-import-file-storage.md)).
- **Explicit resolution:** a connector can say a record fixes a finding (`resolves`), as Prowler PASS results do for their FAIL; filtered scans then never close what they did not look at ([ADR 0012](adr/0012-prowler-reports.md)).
- **Managed runs:** the worker queues one job per target of a managed source; the tool's runner claims it, builds the arguments itself from typed parameters, runs the tool without a shell and pushes the file, which the worker parses under the same job ([ADR 0013](adr/0013-managed-runners-in-practice.md)). Cloud credentials come from where the runner runs, never from Lykoi ([ADR 0014](adr/0014-cloud-credentials-for-runners.md)).
- **Enrichment:** IPs, domains and hashes checked against OpenCTI.

### API (`api/`)

FastAPI under `/v1`, following [ADR 0005](adr/0005-api-conventions.md):

- Bearer tokens (`lykoi_…`) stored only as hashes, with scopes per route. The portal exchanges a token once for an httpOnly session cookie ([ADR 0008](adr/0008-portal-sessions.md)). Runner tokens are bound to one connector and created at install ([ADR 0006](adr/0006-runner-tokens-per-connector.md)).
- Every call is audited (token, route, resource, status), never bodies. If the audit entry cannot be written, the request is refused.
- Errors are RFC 9457 problem documents. Lists use cursor pagination.
- Fields that carry text from sources are marked `x-lykoi-untrusted` in the schema.
- The OpenAPI schema is generated from the code and committed as `api/openapi.json`. A test fails if they drift apart, so every API change shows up in review.

### MCP server (`mcp/`)

Built with the official MCP Python SDK as a client of the API ([ADR 0018](adr/0018-mcp-server.md)), over stdio for local agents and streamable HTTP for remote ones (Compose profile `mcp`). Read-only tools: posture, incidents, problems, entity search, an entity's context and graph, findings. It refuses a token with any scope that is not `…:read`; over HTTP every request brings its own token, so each agent is audited as itself. Fields the API marks `x-lykoi-untrusted`, read from its own OpenAPI schema, reach the model as `{"untrusted": …}`. See `mcp/README.md`.

### CLI (`cli/`) and portal (`portal/`)

Both are API clients. The portal follows `DESIGN.md`. It is a React single-page application built to static files and served by the API container, on the same origin as `/v1` ([ADR 0007](adr/0007-portal-stack.md)).

The portal opens with a first-run assistant that asks, per tool, whether the user already runs it, and then either connects it or sets up the managed runner. Each source has its own page, built from Lykoi's data: status, last run, errors and contribution. Records link out to the tool's own interface at its own URL. Lykoi never embeds third-party interfaces (no iframes or proxied dashboards), because they would bypass its authentication, RBAC and audit.

### Deployment profiles

- **Demo:** Lykoi with recorded demo data, up in under 10 minutes.
- **Default:** Lykoi with the managed runners.
- **`full`:** the default profile plus a single-node Wazuh from its official images, pinned by digest, wired to Lykoi with read-only users whose passwords are generated on every start and kept only in the encrypted source. TLS comes from a CA made at install whose key is then discarded. Lykoi shows the Wazuh agent enrolment command for each platform. The Wazuh dashboard is a separate profile. It needs about 3 GB of RAM, and disk for Wazuh's CVE database, so the 10-minute target does not apply ([ADR 0020](adr/0020-bundled-wazuh.md)). OpenCTI is not included, because of its weight.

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
| Security | TLS everywhere, secrets outside code, RBAC from day one, audit of every call; runners with scoped tokens, no Docker socket, read-only cloud credentials |
| Data | Retention per type, applied daily by the worker: alerts 30 days after they last happened, vulnerabilities and failed checks 30 days after a scan last saw them, resolved findings 90 days, runs 30, audit log 365, entities and relationships no source reports any more 180 (`LYKOI_RETENTION_*`); a deleted source's findings at once. Evidence of open incidents, merge history and demo data are never removed. Nothing leaves the user's environment (no telemetry by default) |
| Extensibility | Documented connector SDK; a new connector in under ~300 lines |
| Quality | Recorded-data tests per connector; CI with SAST, dependency audit and image signing |
| Licence | AGPL-3.0-or-later, SPDX headers, contributions under the same licence (no CLA) |

## Decisions

Architecture decisions are recorded as ADRs in `docs/adr/` (`0001-title.md`), with context, decision and consequences.
