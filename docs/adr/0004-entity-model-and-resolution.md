# 4. Entity model and resolution

Date: 2026-11-19

## Status

Accepted. Its entity kinds and relationships are replaced, and its identifier rules extended, by [ADR 0015](0015-context-graph.md); its resolution rules stand.

## Context

Lykoi's value is connecting what different tools see about the same thing. A Wazuh agent, an EC2 instance found by Prowler and the container image Trivy scanned can all be one server. The entity model decides what "the same thing" is, how sources point at it, and when two records become one entity.

Getting resolution wrong in either direction is costly. If Lykoi merges too little, correlations are missed. If it merges too much, two different machines get mixed up, and an incident about one is blamed on the other. In a security tool, a wrong merge is worse than a missed one.

## Decision

### Entity kinds

| Kind | What it is | Examples of identifiers |
| --- | --- | --- |
| `host` | A machine: physical, virtual or a cloud instance | Wazuh agent, AWS instance ID, hostname |
| `ip` | An IP address | The address itself |
| `user` | A person or service account | AD SID, Entra object ID, user name |
| `service` | Something listening on a host or exposed by the cloud | `host:port/protocol`, load balancer ARN |
| `cloud_account` | An AWS account, Azure subscription or GCP project | Account ID |
| `cloud_resource` | Any other cloud object: bucket, security group, role, function | ARN or provider resource ID |
| `container_image` | A container image | Image digest, `name:tag` |

Vulnerabilities (CVE IDs) are not entities. They are findings attached to entities.

### Identifiers and their strength

Every entity has one or more identifiers, each a `(scheme, value)` pair. Each scheme has a fixed strength, defined in the connector SDK:

- **Strong** identifiers name exactly one real thing, everywhere and for a long time: `aws_instance_id`, `aws_arn`, `aws_account_id`, `azure_resource_id`, `gcp_resource_name`, `image_digest`, `wazuh_agent` (manager plus agent ID), `ad_sid`, `entra_object_id`, and `ip` on an `ip` entity (the address is what the entity is).
- **Weak** identifiers can repeat or change: `hostname`, `fqdn`, `mac`, `image_name` (`name:tag`), `user_name`, `email`.

A strong identifier belongs to one entity at most, which the database enforces with a unique index. Weak identifiers can be shared.

### Resolution

1. A connector emits entity references: kind plus identifiers. It never decides which stored entity they mean.
2. The core looks up the strong identifiers. If none matches, it creates an entity. If one entity matches, it attaches the reference to it.
3. If the reference's strong identifiers match **two** entities, they are the same thing seen twice, so they are merged: the older entity survives, and the other one is marked `merged_into` the survivor. Each merge is recorded in `entity_merges` with the identifier that caused it, and can be undone.
4. **Weak identifiers never cause a merge.** They are stored and searchable, and they produce relationships and suggestions ("these two hosts share a hostname"), but a person confirms. An analyst can also merge or split entities by hand, through the API, and that is audited.
5. An IP that a host uses is a separate `ip` entity, linked to the host with a `has_ip` relationship that carries `first_seen` and `last_seen`. Addresses move (DHCP, cloud reassignments), so the link is time-bound and never merges hosts.

### Relationships

Relationships are directed and typed: `has_ip`, `runs_on` (service → host), `runs_image` (host → container_image), `belongs_to` (cloud_resource or host → cloud_account), `exposes` (host → service), `logged_into` (user → host), `connected_to` (ip → ip). Each has `first_seen` and `last_seen` and the source that reported it. MVP queries go one or two hops, so plain tables are enough (ADR 0002).

### Findings, incidents and risk

- **Findings** are OCSF records: alerts, vulnerabilities, misconfigurations and intelligence matches. They are stored with their OCSF class, severity and time, partitioned by month, and linked to entities with a role (`affected`, `actor`, `target`). Each source gives a stable deduplication key, so a re-import does not duplicate findings.
- **Incidents** group findings from different sources and domains, produced by correlation rules. Each incident stores its explanation: which rule, which findings, and why.
- **Risk** is never a bare number. It is the sum of stored contributions per entity and domain (`endpoint`, `cloud`, `vulnerability`, `identity`, `network`, `threat_intel`). Each contribution says which finding or incident adds how many points, and why.

### Tenancy

One installation is one organisation. There is no tenant column. Multi-tenancy is a paid-edition feature (`docs/OPEN-CORE.md`) and does not live in this repository.

## Consequences

- Wrong merges are unlikely: they need a strong identifier collision, and they can be undone.
- Some real duplicates stay unmerged until a person confirms them, for example two sources that only agree on a hostname. The portal must make those suggestions easy to act on.
- The list of identifier schemes and their strength becomes part of the connector contract. Adding a scheme is a reviewed change to the SDK.
- Risk scores are explainable by construction, at the cost of storing one row per contribution.
