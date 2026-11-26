# 20. A Wazuh bundled with Lykoi, wired to it

Date: 2026-11-26

## Status

Accepted. Builds on [ADR 0003](0003-ingest-modes-and-managed-runners.md) (sources), [ADR 0006](0006-runner-tokens-per-connector.md) (tokens kept out of commands and logs), [ADR 0019](0019-release-images.md) (pinned, signed images).

## Context

Most people who try Lykoi do not run Wazuh yet, and Wazuh is the source that sees machines from inside: agents, open ports, accounts, package CVEs, alerts. The plan (requirement F18) asks for a `full` Compose profile with a single-node Wazuh already connected to Lykoi, and a command to enrol an agent on each host.

Wazuh's own Docker deployment is a starting point, not something to copy:

- Its certificate generator downloads a script from `packages.wazuh.com` every time it runs, with no version or checksum.
- Its examples ship fixed passwords (`SecretPassword`, `kibanaserver`), and the indexer image keeps demo users whose passwords are public.
- Agents enrol with no password.
- The vulnerability database it downloads unpacks to about 11 GB inside the container's own layer, on top of about 16 GB it keeps.
- Its configuration files are GPLv2.

## Decision

- **Profiles.** `--profile wazuh` (and `--profile full`, which also brings the runners and the MCP server) starts the Wazuh manager and indexer, 4.14.11, pinned by digest. The dashboard, Wazuh's own web interface, is a separate `--profile wazuh-dashboard`: about 1 GB of memory that Lykoi does not need to read anything.
- **TLS from a private CA, made locally.** A one-shot `wazuh-certs` service runs `openssl` from the manager image itself. It makes a CA, one certificate per component and an admin certificate for the indexer, then throws away the CA key, so nothing can sign more. Each component's volume gets only its own key, owned by that component's user. Lykoi gets only the CA, and verifies every certificate.
- **No default passwords.** `deploy/.env` must set four: the indexer administrator, the dashboard's internal user, the Wazuh API administrator and the agent enrolment password. `wazuh-indexer-security` writes the indexer's users from them with the image's own hash tool, and leaves out the demo users.
- **Lykoi's users are made for it, read-only, with passwords nobody sees.** On every start, `wazuh-setup` makes the `lykoi` user in the Wazuh API, with a role that allows only `agent:read`, `sca:read` and `syscollector:read`. It makes the `lykoi` user in the indexer, which can read `wazuh-alerts-*` and `wazuh-states-vulnerabilities-*` and nothing else. Both get new random passwords on every start. They go through memory to `python -m lykoi.api.admin ensure-source`, which creates or updates the `Wazuh` source with them, encrypted. Settings a person changed in that source are kept.
- **Agents need the enrolment password.** The manager requires it (`authd`). It listens for agents on TCP 1514 and 1515, on every interface unless `LYKOI_WAZUH_AGENT_BIND` says otherwise. The Wazuh API and the indexer are not published.
- **Enrolment commands come from the connector.** Any connector can offer them (`Connector.enrolment`), and the API serves them at `GET /v1/sources/{id}/enrolment` only to tokens that may change sources, since they hold the password. The portal shows them on the source's page, per platform, only when asked.
  - Every command installs the manager's exact agent version.
  - Every command checks the package is Wazuh's: the signed package repository on Linux, the package signature on Windows and macOS.
  - Values are quoted for the shell they run in.
  - Pasted at once, the commands stop at the first failure.
- **"See in Wazuh".** A connector can link an entity to the tool's own page about it (`Connector.links`), from the source's settings and the entity's identifiers. Wazuh links an agent's host, and the findings on it, to the agent's page in the dashboard when the source has a `dashboard_url`. The portal opens it in a new tab without the referrer, and never embeds it.
- **Vulnerability detection is on, with a switch.** Host CVEs are what most people want from Wazuh, so it stays on. `WAZUH_VULNERABILITY_DETECTION=false` turns it off on machines without about 30 GB free for Docker. Wazuh unpacks the database in a volume, never in the container's layer.
- **Lykoi's own files, not upstream's.** The indexer's `opensearch.yml` and the dashboard's configuration are written for Lykoi. The manager keeps the image's own `ossec.conf`. A script run by the image's `/entrypoint-scripts` hook adjusts it: it points the manager at the bundled indexer, requires the enrolment password and serves the API with the bundled certificate.

## Consequences

- `docker compose --profile wazuh up` gives a Wazuh that Lykoi reads with TLS verification and least privilege, with no step by hand. An agent installed with the portal's command appears in Lykoi after the next collection.
- The indexer reads its users' files only on its first start. Changing an administrator password later goes through the indexer's security API, as the README says. Lykoi's own passwords rotate on every start.
- The certificates last ten years. Deleting the `wazuh-*-certs` volumes makes new ones on the next start.
- On Linux, the indexer needs `vm.max_map_count` of at least 262144 on the host.
- The bundle needs about 3 GB of memory without the dashboard. With vulnerability detection, it also needs about 30 GB of disk while the database is first unpacked, and about 16 GB after that.
- A Wazuh the team already runs stays a normal source. The bundle is for those who have none.
