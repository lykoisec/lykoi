---
title: Risk that explains itself
description: How Lykoi scores an asset from 0 to 100, and how every point is traceable.
sidebar:
  order: 5
---

Every entity has a **risk** from 0 to 100, and higher is worse. It is never a bare number: it
is the sum of lines, and each line says which problem or incident adds how many points, and
why ([ADR 0010](https://github.com/lykoisec/lykoi/blob/main/docs/adr/0010-correlation-and-risk.md)).

## Where the points come from

**Problems** add one line per entity and problem, by the worst open severity. A problem that
repeats a thousand times on a host is still one line.

| Worst open severity | Points |
| --- | --- |
| Critical | 10 |
| High | 5 |
| Medium | 2 |
| Low | 0.5 |

A CVE that CISA KEV lists as exploited counts as Critical, and one with an EPSS of 0.5 or more
as at least High, and the line says so.

**Incidents** add to each entity they affect: Critical 30, High 20, Medium 10.

## Domains and caps

Each problem belongs to a domain, from what it is and what it is on:

| Domain | What counts | Cap |
| --- | --- | --- |
| Vulnerability | CVEs and advisories | 40 |
| Endpoint | Everything else: detections and checks on hosts, workloads, services and web applications | 40 |
| Cloud | Checks on cloud accounts and resources | 40 |
| Identity | Cloud IAM checks, and anything on a user | 30 |
| Network | Anything on an address | 30 |
| Threat intelligence | Matches with a feed of malicious indicators | 30 |

Points stop adding up at the domain's cap, so thousands of low findings in one domain cannot
outweigh a single incident. Incidents count outside the caps. The total stops at 100.

## Posture by domain

The overview shows how each domain is doing on the same 0 to 100 scale. A domain's risk is
the mean of what that domain adds to its ten riskiest assets, against the domain's cap. An
asset's own risk adds up all its domains.

A domain with no source that covers it says so, instead of showing 0: no data is not the
same as no risk.

## Changing the weights

The weights and caps are product decisions, kept in one place
(`core/src/lykoi/core/risk.py`). When they change, scores are recomputed, and the lines
always show the arithmetic.
