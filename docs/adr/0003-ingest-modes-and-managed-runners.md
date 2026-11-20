# 3. Ingest modes and managed runners

Date: 2026-11-19

## Status

Accepted. Runner tokens are partially superseded by [ADR 0006](0006-runner-tokens-per-connector.md): they are bound to a connector, not a source, and created at install.

## Context

The first design assumed every source is a tool the user already runs, and that Lykoi reads its API. That leaves most of the work to the user: install Prowler, run a scan, create an API key, paste it into Lykoi, then repeat for Wazuh, Trivy and every other tool. Many people would give up before they see a single correlation, and "easy to try" is one of the project's principles.

That assumption is also wrong for half of the planned sources. Wazuh, OpenCTI and Prowler App are services with an API. Prowler (as a CLI), Trivy and Nuclei are command-line scanners: they run, write a results file and exit. There is no API to read.

So Lykoi needs more than one way to get data, and it should be able to run the scanners for the user.

## Decision

### Three ingest modes

| Mode | How data arrives | For whom | Tools |
| --- | --- | --- | --- |
| **Connect** | Lykoi reads the tool's API | People who already run the tool | Wazuh, OpenCTI, Prowler App, DefectDojo |
| **Import** | Results files are pushed to the Lykoi API (CLI, CI job, upload) | People who already run scanners, for example in CI | Prowler (`json-ocsf`), Trivy (JSON), Nuclei (JSONL) |
| **Managed** | A Lykoi runner executes the scanner on a schedule or on demand and imports the results | People starting from scratch | Prowler, Trivy, Nuclei |

All three produce the same raw records for the same per-source normaliser. The core does not know, and must not care, which mode a record came from. Managed is Import with Lykoi running the tool.

### Runners

- A runner is a container built on the tool's upstream image, plus a small Lykoi entrypoint. There is one runner per tool, in `runners/`.
- **Lykoi never starts containers itself and never gets the Docker socket**, which would mean root on the host. Runners are deployed next to Lykoi, by Docker Compose now and as Kubernetes CronJobs with the Helm chart later.
- Runners are API clients, like the portal, the CLI and the MCP server. Each runner authenticates with its own token, scoped to "read my jobs and targets, push results for my source". It has no other permission and no database access.
- Jobs live in the PostgreSQL task queue that is already in the stack. A runner polls for work, runs the tool with typed parameters (never a shell command or free text), and pushes the results through the Import endpoint.
- Cloud credentials for Prowler should be ambient where possible: an instance profile, workload identity or OIDC. When keys are needed, they are read-only, stored encrypted and handed only to the runner that needs them. Lykoi ships the minimal read-only IAM policy for the user to apply.
- Runner images pin the upstream tool version. A version bump is a reviewed change, with the recorded-data tests run against the new output.

### The `full` Compose profile

`docker compose --profile full up` starts Lykoi with the runners and a single-node Wazuh, wired together with generated credentials, so there is no key to copy. Wazuh runs from its official images, unmodified. Lykoi shows the Wazuh agent enrolment command, already filled in, because installing an agent on each host is the one step no tool can skip.

OpenCTI is not part of `full`, because of its weight (Elasticsearch, RabbitMQ, Redis and MinIO). It stays a Connect source.

The `full` profile is not covered by the "demo in under 10 minutes" requirement, because Wazuh alone needs several GB of RAM. The demo remains a lightweight profile with recorded data.

### First-run assistant and source pages

- The portal starts with an assistant that asks, per tool, "Do you already run it?". If yes, the user connects it. If not, the assistant sets up the managed runner, or points to the `full` profile for Wazuh.
- Lykoi must be useful with one source and get better with each new one. Prowler and Trivy alone, without any agent, already give a first correlation, such as an internet-facing resource running an image with a critical vulnerability.
- Each source has a page in the portal, built from Lykoi's own data through its API: connection or runner status, last run, errors, what it contributes. Records link out to the tool's own interface ("Open in Wazuh") at its own URL.
- **Lykoi never embeds third-party interfaces** (no iframes, no reverse-proxied dashboards). They would bypass Lykoi's authentication, RBAC and audit, need a second login, and break with every upstream release.

## Consequences

- Onboarding becomes a few questions instead of a manual setup per tool, which serves the "easy to try" principle.
- Lykoi becomes an executor of third-party tools and a holder of cloud credentials. The attack surface grows. The runner design limits it (separate containers, scoped tokens, no Docker socket, typed jobs, read-only credentials), and the threat model must cover runners before the first release.
- There are more moving parts: one runner per scanner and, in `full`, a Wazuh deployment. This ADR is the justification that CLAUDE.md asks for before adding services.
- The connector SDK grows from one entry point to three: `collect` for Connect, a parser for Import and Managed, and a runner specification for Managed. The SDK signature will change accordingly, together with the entity model.
- Keeping upstream tool versions current becomes recurring work, made safer by pinned images and recorded-data tests.
- New public requirements F16 to F18 are added to `docs/ROADMAP.md`, and Managed mode moves into the MVP.
