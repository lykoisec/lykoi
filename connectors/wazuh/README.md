# Wazuh connector

Reads from Wazuh 4.8 to 4.14 (tested with 4.14.9). Read-only, in Connect mode. Wazuh 5 is not supported yet: [#80](https://github.com/lykoisec/lykoi/issues/80).

| Data | Where | In Lykoi |
| --- | --- | --- |
| Agents | Server API | `host` entities (strong identifier `wazuh_agent` = instance plus agent ID), their `ip` and a `has_ip` relationship |
| Addresses (syscollector `netaddr`) | Server API | Every address of every interface: the host `has_ip` each one. Private addresses are identified in the agents' network (see `network_scope`); loopback and link-local ones are left out |
| OS (syscollector `os`) | Server API | The machine's own host name, as a weak identifier, and its OS |
| Hardware (syscollector `hardware`) | Server API | On EC2 the board serial is the instance ID: then it becomes the host's `aws_instance_id`, and the agent and Prowler's instance are one host. Any other serial is not kept |
| Accounts (syscollector `users`) | Server API | Accounts that can log in and have a session open: the `user` `logged_into` the host. System accounts, password fields and home directories are not kept |
| Listening ports (syscollector) | Server API | `service` entities that the host `exposes` |
| Failed SCA checks | Server API | OCSF Compliance Findings |
| Vulnerabilities | Indexer, `wazuh-states-vulnerabilities-*` | OCSF Detection Findings with the CVE and package |
| Alerts at or above `min_alert_level`, and those with a technique correlation reads (T1110, T1078, T1098, T1136) at any level | Indexer, `wazuh-alerts-4.x-*` | OCSF Detection Findings, linked to the host (affected), the source IP (actor) and the target user. A successful login (group `authentication_success`, or MITRE T1078 as on rule 40112) means the user `logged_into` the host; the source IP is `connected_to` the agent's address |

Alerts also have a live pass: every 30 seconds, between collections, Lykoi reads only the alerts new since the last pass, in one indexer query, and correlates them at once. Agents, inventory and vulnerabilities follow the source's schedule ([ADR 0021](../../docs/adr/0021-collection-cadence.md)).

The graph these build is described in [ADR 0015](../../docs/adr/0015-context-graph.md).

## Settings

| Setting | Default | Notes |
| --- | --- | --- |
| `manager_url` | | Server API, for example `https://wazuh.manager:55000` |
| `indexer_url` | | Indexer, for example `https://wazuh.indexer:9200` |
| `manager_username`, `indexer_username` | | Use read-only users (see below) |
| `instance` | manager host and port | Label used in entity identifiers. Set it if two deployments could share a URL |
| `network_scope` | this deployment | The network the agents' private addresses live in, if another source sees the same network, for example `aws:subnet-0abc` for an AWS subnet. Empty: they stay in this deployment's own network, so `10.0.1.5` here is never joined to a `10.0.1.5` elsewhere |
| `ca_cert_pem` | | PEM of the CA that signed the certificates |
| `verify_tls` | `true` | Turn off only for labs with self-signed certificates. The connection test says so |
| `min_alert_level` | `7` | Alerts below this rule level are ignored, except logins, failed logins and account changes: a failed SSH login is level 5 and a successful one level 3, and correlation needs both |
| `ignore_rule_ids` | `[]` | Alert rules to skip, for known and accepted noise |
| `initial_lookback_hours` | `24` | How far back the first collection reads alerts |
| `agent_address` | | The address agents reach the manager at, for the enrolment commands |
| `agent_version` | | The agent version the enrolment commands install: the manager's, or older |
| `dashboard_url` | | The Wazuh dashboard, for **See in Wazuh** links from hosts and their findings |

Credentials (`manager_password`, `indexer_password`, and optionally `enrolment_password`) go in the source's `secrets`, which Lykoi stores encrypted.

## Adding machines

With `agent_version` set, the source's page in the portal shows how to install and enrol the Wazuh agent on Debian or Ubuntu, Red Hat-family Linux, Windows and macOS, and the API serves the same at `GET /v1/sources/{id}/enrolment` to tokens with `sources:write`. Each command installs that exact version and checks the package is Wazuh's (the signed repository on Linux, the package signature on Windows and macOS), and stops at the first failure. With `enrolment_password` stored, the commands carry it: share them as you would the password.

## The bundled Wazuh

`lykoi.connectors.wazuh.bundled` wires the Wazuh of Lykoi's `full` Compose profile to Lykoi ([ADR 0020](../../docs/adr/0020-bundled-wazuh.md)). It makes the read-only users below with new random passwords on every start, and prints the source's settings for `python -m lykoi.api.admin ensure-source`.

### Least privilege

- **Server API:** a user whose role allows only `agent:read`, `sca:read` and `syscollector:read`.
- **Indexer:** a user with `read` on `wazuh-alerts-*` and `wazuh-states-vulnerabilities-*`.

## Tests and fixtures

Tests run against `tests/fixtures/lab-4.14.9.jsonl`, recorded from a lab with:

```sh
WAZUH_MANAGER_URL=… WAZUH_INDEXER_URL=… WAZUH_MANAGER_USER=… WAZUH_MANAGER_PASSWORD=… \
WAZUH_INDEXER_USER=… WAZUH_INDEXER_PASSWORD=… WAZUH_VERIFY_TLS=false RECORD_REDACT="yourname=analyst" \
uv run python -m lykoi.connectors.wazuh.record connectors/wazuh/tests/fixtures/lab-4.14.9.jsonl
```

`tests/fixtures/lab-4.14.9-inventory.jsonl` holds the machine inventory, recorded from the same lab with `--kinds address,os,hardware,account`.

Never record from production: fixtures are committed. The recorder caps the volume, replaces the names in `RECORD_REDACT` and refuses to write output that contains a password. Read the output before committing it.
