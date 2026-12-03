---
title: Configuration
description: Every setting in deploy/.env, what it does and its default.
sidebar:
  order: 6
---

Lykoi reads its settings from `deploy/.env`. Copy `deploy/.env.example` to start: it lists
the same settings as this page, with their defaults. After a change, run the same
`docker compose … up -d` again so the containers pick it up.

`deploy/.env` holds secrets. Keep it out of version control and back it up with the
database ([Back up and upgrade](/install/backup-upgrade/)).

## Database and secrets

| Setting | Default | What it does |
| --- | --- | --- |
| `POSTGRES_DB` | `lykoi` | The database name |
| `POSTGRES_USER` | `lykoi` | The database user |
| `POSTGRES_PASSWORD` | none | The database password. Change it |
| `LYKOI_SECRET_KEY` | none, required | Encrypts the credentials of sources. Generate one with `openssl rand -base64 32 \| tr '+/' '-_'`. Without it, stored credentials cannot be read |

## Images and ports

| Setting | Default | What it does |
| --- | --- | --- |
| `LYKOI_IMAGE_REGISTRY` | empty | Empty: build the images from the checkout. `ghcr.io/lykoisec/`: run a published release ([Run a release](/install/release/)) |
| `LYKOI_VERSION` | `dev` | The release to run, for example `0.1.0` |
| `LYKOI_API_PORT` | `8000` | The API and the portal, on `127.0.0.1` |

## Portal sessions

| Setting | Default | What it does |
| --- | --- | --- |
| `LYKOI_SESSION_COOKIE_SECURE` | `true` | Browsers only send the session cookie over HTTPS or to `localhost`. Set `false` only for a lab reached over plain HTTP from another machine, never in production |
| `LYKOI_SESSION_IDLE_MINUTES` | `120` | A session ends after this long without use (5 or more) |
| `LYKOI_SESSION_MAX_HOURS` | `12` | A session ends this long after sign-in, used or not |

Sessions are described in [ADR 0008](https://github.com/lykoisec/lykoi/blob/main/docs/adr/0008-portal-sessions.md).

## MCP server

With `--profile mcp` or `full` ([MCP server](/api/mcp/)).

| Setting | Default | What it does |
| --- | --- | --- |
| `LYKOI_MCP_PORT` | `8001` | Its port, on `127.0.0.1` |
| `LYKOI_MCP_ALLOWED_HOSTS` | `127.0.0.1:*,localhost:*` | The `Host` headers it accepts, separated by commas; `host:*` allows any port. Add your reverse proxy's name to reach it from other machines |
| `LYKOI_MCP_ALLOWED_ORIGINS` | empty | The `Origin` headers it accepts from browsers, separated by commas. Empty: no browser page may call it |

## Imports

| Setting | Default | What it does |
| --- | --- | --- |
| `LYKOI_IMPORT_MAX_BYTES` | `104857600` (100 MB) | The largest results file the API accepts, as uploaded: a gzip file counts compressed |
| `LYKOI_IMPORT_MAX_EXPANDED_BYTES` | `1073741824` (1 GB) | What a gzip upload may expand to in the worker |

## Runners

With `--profile runners` or `full` ([Runners](/sources/runners/)).

| Setting | Default | What it does |
| --- | --- | --- |
| `LYKOI_RUNNER_TIMEOUT_SECONDS` | `1800` | How long a Trivy scan may take before the runner stops it |
| `LYKOI_PROWLER_TIMEOUT_SECONDS` | `7200` | The same for Prowler, which checks every region of an account |
| `LYKOI_NUCLEI_TIMEOUT_SECONDS` | `3600` | The same for Nuclei |
| `LYKOI_TRIVY_CONCURRENCY` | `3` | Trivy scans at once, up to 16. Each is a process of the tool |
| `LYKOI_NUCLEI_CONCURRENCY` | `3` | Nuclei scans at once |
| `LYKOI_PROWLER_CONCURRENCY` | `2` | Prowler scans at once. Prowler takes the most memory |

## Retention

The worker applies these once a day. What Lykoi keeps grows with the estate, not with time
([Findings and problems](/concepts/findings/#how-long-lykoi-keeps-things)). Evidence of open
incidents, merge history and the demo's data always stay. All in days, 1 or more.

| Setting | Default | What it removes |
| --- | --- | --- |
| `LYKOI_RETENTION_EVENTS_DAYS` | `30` | Alerts, this long after they last happened |
| `LYKOI_RETENTION_UNCHECKED_DAYS` | `30` | Vulnerabilities and failed checks, this long after a scan last saw them. Each source's page warns a week before |
| `LYKOI_RETENTION_RESOLVED_DAYS` | `90` | Resolved findings, this long after they resolved |
| `LYKOI_RETENTION_RUNS_DAYS` | `30` | Runs and import records, this long after they finished |
| `LYKOI_RETENTION_AUDIT_DAYS` | `365` | Audit log entries |
| `LYKOI_RETENTION_ENTITIES_DAYS` | `180` | Entities and relationships no source reports any more |

## Bundled Wazuh

With `--profile wazuh` or `full` ([Bundled Wazuh](/install/bundled-wazuh/)). Every password
is required and has no default. Generate each one, for example with
`python3 -c 'import secrets; print("Wz1." + secrets.token_urlsafe(24))'`.

| Setting | Default | What it does |
| --- | --- | --- |
| `WAZUH_INDEXER_PASSWORD` | none | The indexer's `admin` password. Read on the first start only |
| `WAZUH_DASHBOARD_PASSWORD` | none | The dashboard's user in the indexer. Read on the first start only |
| `WAZUH_API_PASSWORD` | none | The Wazuh API's password: upper and lower case letters, a digit and a symbol |
| `WAZUH_ENROLMENT_PASSWORD` | none | What new agents enrol with. It is in the enrolment commands the portal shows |
| `LYKOI_WAZUH_AGENT_ADDRESS` | empty | The address agents reach this machine at, for those commands |
| `LYKOI_WAZUH_AGENT_BIND` | `0.0.0.0` | The interface agents connect to, on TCP 1514 and 1515 |
| `WAZUH_VULNERABILITY_DETECTION` | `true` | Host CVEs from Wazuh. Its database needs about 30 GB free while it is first unpacked and 16 GB after; `false` turns it off on small machines |
| `WAZUH_INDEXER_HEAP` | `1g` | The indexer's Java heap. The indexer uses about twice this in all |
| `LYKOI_WAZUH_DASHBOARD_PORT` | `5601` | The Wazuh dashboard's port on `127.0.0.1`, with `--profile wazuh-dashboard` |
| `LYKOI_WAZUH_DASHBOARD_URL` | empty | The dashboard's address as people open it, for the **See in Wazuh** links in Lykoi |
