# Roadmap

Four phases. Each ends with a gate that must be met before moving on. Dates are estimates for one person working part time and will be reviewed after Phase 0.

## Phase 0: Foundations (weeks 1–4)

- Repository, AGPL-3.0 licence and CLA
- Ingest modes and runners decided ([ADR 0003](adr/0003-ingest-modes-and-managed-runners.md))
- Entity model
- API and OpenAPI schema
- Wazuh connector
- 10 interviews with people who run Wazuh, mostly at MSSPs

## Phase 1: MVP v0.1 (months 2–3)

- Prowler and Trivy connectors, with managed runners and import, and the problem grouping work each one brings ([ADR 0009](adr/0009-finding-problems.md)):
  - with Trivy (import done, [ADR 0011](adr/0011-import-file-storage.md); managed runner done, [ADR 0013](adr/0013-managed-runners-in-practice.md); private registries to come): advisories without a CVE grouped by their ID (done); a finding in several problems when it has several CVEs, advisory keys joined to their CVE, and the source instance in keys of local detection rules;
  - with Prowler (import of AWS and Kubernetes reports done, [ADR 0012](adr/0012-prowler-reports.md); managed runner for AWS done, [ADR 0014](adr/0014-cloud-credentials-for-runners.md); Azure and GCP to come): checks from different tools that declare the same standard control grouped together, compared with Wazuh SCA;
  - each connector adds a golden file of problem keys from recorded data.
- Nuclei connector, import and managed runner ([ADR 0016](adr/0016-nuclei-scans.md)): the web layer of the graph (done)
- The context graph for every source ([ADR 0015](adr/0015-context-graph.md)): Prowler, Wazuh and Trivy draw it (done); Nuclei adds domains, web apps and services (done)
- Threat intelligence enrichment ([ADR 0017](adr/0017-threat-intelligence.md)): public feeds first (CISA KEV and EPSS for CVEs, done; abuse.ch ThreatFox and URLhaus for addresses, domains, URLs and hashes, done), with no service to run; MISP and OpenCTI as optional connectors for teams that already run them, last
- Correlation and risk score
- Portal with first-run assistant and source pages, and MCP server
- `full` Compose profile with Wazuh ([ADR 0020](adr/0020-bundled-wazuh.md)): a single-node Wazuh wired to Lykoi with read-only users, and the agent enrolment commands in the portal (done)
- Demo running in 10 minutes: `./deploy/demo.sh`, about two minutes from a fresh checkout with a cold build (done)

**Gate:** 10 beta users running the demo.

## Phase 2: v0.2–v0.3 (months 4–6)

- Post-quantum readiness, first in v0.2:
  - a finding for every TLS service that does not offer a post-quantum key exchange (ML-KEM, NIST FIPS 203), so a team sees what its migration still has to cover, linked to the host or web application that serves it; the probe and where it runs get an ADR first
  - source credentials encrypted with AES-256-GCM instead of Fernet (AES-128), with a migration that re-encrypts what is stored
- `lykoi` CLI
- Response actions, with Shuffle for multi-step playbooks
- To evaluate: send an incident to DFIR-IRIS as a case, with its explanation and entities, so the team works it where it already manages cases
- Velociraptor and Zeek connectors
- Falco connector and Helm chart

**Gate:** 3 MSSPs in pilot.

## Phase 3: v0.4 (months 7–12)

- Attack paths over the graph (cloud and identity first)
- Identity (BloodHound)

## Requirements

| ID | Requirement | Phase |
| --- | --- | --- |
| F1 | Wazuh connector: alerts, agents, vulnerabilities and configuration assessment (SCA) through its API | MVP |
| F2 | Prowler connector: AWS findings in OCSF | MVP |
| F3 | Vulnerability connector: Trivy or Nuclei (or DefectDojo as aggregator) | MVP |
| F4 | Threat intelligence enrichment: known IPs, domains, URLs, hashes and exploited CVEs, from public feeds; MISP and OpenCTI when a team runs them | MVP |
| F5 | Normalisation of all events and findings to OCSF | MVP |
| F6 | Entity inventory (host, IP, user, cloud resource, service) with cross-source resolution | MVP |
| F7 | Correlation engine: rules that group signals into incidents; Sigma where it fits | MVP |
| F8 | Explainable risk score per asset and per domain | MVP |
| F9 | REST API with OpenAPI and scoped token authentication | MVP |
| F10 | Read-only MCP server: search entities, asset context, incidents, posture | MVP |
| F11 | Portal: posture per domain, asset 360 view, incident queue | MVP |
| F12 | `lykoi` CLI to connect sources and query | v0.2 |
| F13 | Response: catalogue of actions executed through Wazuh, Velociraptor, cloud APIs, identity and Shuffle, with approval and audit | v0.3 |
| F14 | Velociraptor, Zeek/Suricata, Falco and BloodHound connectors | v0.3+ |
| F15 | Attack paths over the graph (cloud and identity first) | v0.4+ |
| F16 | Ingest modes: connect to a tool's API, import pushed results files, or run the scanner as a managed runner (Prowler, Trivy, Nuclei) | MVP |
| F17 | First-run assistant that connects existing tools or sets up managed ones, and one portal page per source linking out to the tool | MVP |
| F18 | `full` Compose profile with a single-node Wazuh wired to Lykoi, and the agent enrolment command shown per host | MVP |
| F19 | Post-quantum readiness: find TLS services without a post-quantum key exchange; Lykoi's own secrets at rest with AES-256 | v0.2 |

Anything not marked MVP is planned but does not block the first release.
