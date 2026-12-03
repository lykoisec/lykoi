# 10. Correlation, risk and resolving what is gone

Date: 2026-11-21

## Status

Accepted.

## Context

Lykoi has findings grouped by problem (ADR 0009) and an entity graph (ADR 0004). It still cannot answer its own question, "what should I deal with first?":

- Nothing links signals from different sources or domains into one story (an SSH brute force, then a login, then a new SSH key, on a host with an exploitable OpenSSH).
- Every entity's risk is 0; the tables for risk contributions and incidents exist but nothing fills them.
- A patched vulnerability or a fixed configuration stays an open finding forever, because nothing notices it is gone.

The portal designs expect incidents with an explanation (G6), entity roles (G25), next steps (G23), a risk score out of 100 split by domain (G18), and incidents that resolve when rescans no longer see their findings (D13, G27).

## Decision

### Rules are typed Python, written against OCSF, never against one tool

- A rule is a small Python class in `core/src/lykoi/core/correlation/rules/`: an ID, a name, a description, a time window, a severity, next steps, and a `match` method. Each has tests on recorded data.
- Rules speak OCSF and the graph, not tool rule numbers: MITRE ATT&CK techniques (`finding_info.attacks`), vulnerability severity, finding roles (affected, actor, target) and relationships (`exposes`). A rule written for "T1110 then T1078 on the same host" works for Wazuh today and any other detection source later. Connectors therefore put ATT&CK in `finding_info.attacks`, where OCSF expects it.
- A YAML format may come later, when people outside the project write rules; it would compile to the same structure. Sigma stays out of correlation: it detects on one log line, which sources already do.

The first four rules:

| ID | Name | Matches | Severity |
| --- | --- | --- | --- |
| `lykoi.access-after-brute-force` | Access after brute force | A successful login (T1078) on a host, from an IP that brute forced it (T1110) in the hour before | High |
| `lykoi.persistence-after-access` | Persistence after access | Access after brute force, then account or SSH key changes (T1098) on the same host within an hour | Critical |
| `lykoi.access-to-vulnerable-host` | Access to a vulnerable host | Access after brute force on a host with an open High or Critical vulnerability | Critical |
| `lykoi.brute-force-on-exposed-service` | Brute force on an exposed service | Brute force (T1110) against a host that exposes a listening service, without access yet | Medium |

### Incidents

- The engine runs after every collection or import, over findings stored since its last run, and can be re-run in full.
- An incident has a stable key: the rule, its anchor entity (the host) and the window it started in. A match inside an open incident's window updates that incident (new findings, last seen) instead of opening another.
- Each incident stores a typed explanation: the rule (ID, name, description), the window, and the matched conditions in time order, each with its finding, source, time, what matched and its condition name; the entities with their role; and next steps. The API serves it as data, never as text to interpret.
- People acknowledge and resolve incidents (`incidents:write`). Incidents also resolve on their own (see below) and say what resolved them.

### Risk: 0 to 100, higher is worse

- An entity's risk is the sum of stored contributions, capped per domain and at 100 overall. Every contribution says which problem or incident adds how many points, and why.
- **Findings** add one contribution per entity and problem (not per finding, so 5,978 rootcheck alerts are one line), by the problem's worst open severity: Critical 10, High 5, Medium 2, Low 0.5, other 0.
- **Domain** comes from the problem and the entity: a CVE is `vulnerability`; a cloud IAM check (a check ID starting with `iam_`: users, roles, policies, the root user) is `identity`; anything else on a cloud account or resource is `cloud`; on a user, `identity`; on an IP, `network`; threat intelligence matches are `threat_intel`; the rest is `endpoint`.
- **Caps:** `vulnerability`, `endpoint` and `cloud` up to 40 each; `identity`, `network` and `threat_intel` up to 30 each.
- **Incidents** add to each affected entity: Critical 30, High 20, Medium 10, outside the domain caps, still within 100.
- **Posture** per domain uses the same direction: the mean domain risk of the ten riskiest entities in that domain, scaled to 0–100. One scale, one direction, everywhere in the product.
- Risk is recomputed for the entities each run touches, and in full on demand.

### Resolving what is gone

- Findings are either **events** (alerts) or **state** (a vulnerability present, a check failing). OCSF tells them apart: compliance findings and detection findings with `vulnerabilities` are state.
- Every collection marks the state findings it sees (`last_collected_at`). After a successful collection, a source's state findings it did not see are resolved, recording the job that resolved them. If one comes back, it reopens.
- An incident resolves on its own when all its state findings are resolved and no new event finding has joined it for 7 days. It records what resolved it: a person (token), or a source and job, or the quiet period. An attack (brute force, access, persistence, a login from a listed address) closes on its activity alone after the 7 quiet days: the host's open vulnerabilities and a feed still listing the address are context, some are never fixed, and they stay open as findings of their own. The closing says what is still open. New activity reopens it (2026-11-30).
- Event findings are never resolved by absence; retention removes them.
- **Nothing old keeps adding risk (2026-12-03).** Until then retention removed only resolved findings, so an alert from months ago, a vulnerability no scan had checked since, or the findings of a deleted source stayed open and kept their points. Now the worker's daily retention removes alerts 30 days after they last happened (`LYKOI_RETENTION_EVENTS_DAYS`), and vulnerabilities and failed checks 30 days after a scan last saw them (`LYKOI_RETENTION_UNCHECKED_DAYS`), then recomputes risk; deleting a source removes its findings at once. Evidence of an open incident and demo data stay. Each source's page warns a week before, and says to scan again.

## Consequences

- Overview, Incidents, the entity risk and the finding pages' "why it matters here" get real data.
- Rules are code: adding one needs a pull request with tests, which keeps them reviewed while there are few.
- The risk weights and caps are product decisions in one place (`core/src/lykoi/core/risk.py`); changing them recomputes scores, and the explanation always shows the arithmetic.
- Collections that read only part of a source (filters, failed pages) must not resolve state findings: only a fully successful collection does.
- New API: incidents list, detail and status change; posture; incidents per entity (G4); entity roles (G25), next steps (G23) and what resolved an incident (G27) in incident detail.
