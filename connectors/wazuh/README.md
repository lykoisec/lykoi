# Wazuh connector

Reads from Wazuh 4.8 or newer (tested with 4.14.9). Read-only, in Connect mode.

| Data | Where | In Lykoi |
| --- | --- | --- |
| Agents | Server API | `host` entities (strong identifier `wazuh_agent` = instance plus agent ID), their `ip` and a `has_ip` relationship |
| Listening ports (syscollector) | Server API | `service` entities that the host `exposes` |
| Failed SCA checks | Server API | OCSF Compliance Findings |
| Vulnerabilities | Indexer, `wazuh-states-vulnerabilities-*` | OCSF Detection Findings with the CVE and package |
| Alerts at or above `min_alert_level` | Indexer, `wazuh-alerts-4.x-*` | OCSF Detection Findings, linked to the host (affected), the source IP (actor) and the target user |

## Settings

| Setting | Default | Notes |
| --- | --- | --- |
| `manager_url` | | Server API, for example `https://wazuh.manager:55000` |
| `indexer_url` | | Indexer, for example `https://wazuh.indexer:9200` |
| `manager_username`, `indexer_username` | | Use read-only users (see below) |
| `instance` | manager host and port | Label used in entity identifiers. Set it if two deployments could share a URL |
| `ca_cert_pem` | | PEM of the CA that signed the certificates |
| `verify_tls` | `true` | Turn off only for labs with self-signed certificates. The connection test says so |
| `min_alert_level` | `7` | Alerts below this rule level are ignored |
| `ignore_rule_ids` | `[]` | Alert rules to skip, for known and accepted noise |
| `initial_lookback_hours` | `24` | How far back the first collection reads alerts |

Credentials (`manager_password`, `indexer_password`) go in the source's `secrets`, which Lykoi stores encrypted.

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

Never record from production: fixtures are committed. The recorder caps the volume, replaces the names in `RECORD_REDACT` and refuses to write output that contains a password. Read the output before committing it.
