---
title: Findings and problems
description: What a finding is, how repeats become one problem, and how findings resolve on their own.
sidebar:
  order: 3
---

## Findings

A **finding** is one thing a source reported: an alert, a vulnerability, a failed
configuration check, or a match with a threat intelligence feed. Lykoi stores each one in
[OCSF](https://ocsf.io), the open schema for security data, with its severity, its time and
the source's own record. It links each finding to the entities it is about, with a role:

- **affected:** the host, image or resource the finding is on;
- **actor:** who did it, for example the address that tried the passwords;
- **target:** what they went after, for example the account.

Severity is always a word and a colour: Critical, High, Medium, Low, Info.

A finding is **new**, **in progress**, **suppressed** or **resolved**. Today Lykoi sets these
itself; changing a finding by hand is planned.

## Problems

Sources repeat themselves. One CVE shows up once per host that has the package, and a single
Wazuh rule can fire thousands of times. A list of findings is noise, so Lykoi groups the
repeats of the same thing into a **problem**: one row per thing to fix or investigate, with
how many entities it touches ([ADR 0009](https://github.com/lykoisec/lykoi/blob/main/docs/adr/0009-finding-problems.md)).

| The finding has | It joins the problem | Example |
| --- | --- | --- |
| A CVE | of that CVE, whatever tool found it | `CVE-2024-6387`, from Wazuh and Trivy alike |
| An advisory without a CVE | of that advisory | `GHSA-…`, a Debian `TEMP-` ID |
| A configuration check | of that tool's check | A Prowler check, a Wazuh CIS check |
| A detection rule | of that tool's rule | Wazuh rule 5760 |

A problem's severity is its worst finding's. Problems are a grouping, not a story: different
things that tell one story become an [incident](/concepts/incidents/).

## What the world knows about a CVE

A CVE weighs more when it is being used. If CISA KEV lists it as exploited in the wild, it
counts as Critical wherever it is found, and its problem says so. An EPSS score of 0.5 or more
counts as at least High ([Threat intelligence](/sources/threat-intel/)).

## Resolving what is gone

Findings are of two sorts:

- **State:** something that is true now, such as a vulnerability present or a check failing.
- **Events:** something that happened, such as an alert.

After each fully successful collection or scan, a state finding the source no longer reports
is **resolved**, with the run that resolved it. If it comes back, it reopens. A partial
collection, or a scan filtered to some checks or regions, resolves nothing it did not look at.
Prowler resolves a check only when it reports it as passed.

Events are never resolved by absence: an alert stays what it was, until retention removes it.

## How long Lykoi keeps things

The worker cleans up once a day:

| What | Kept for, by default | Setting |
| --- | --- | --- |
| Alerts and other events | 30 days after they last happened | `LYKOI_RETENTION_EVENTS_DAYS` |
| Vulnerabilities and failed checks no scan has seen again | 30 days after a scan last saw them | `LYKOI_RETENTION_UNCHECKED_DAYS` |
| Findings of a deleted source | Removed with the source | |
| Resolved findings | 90 days after they resolved | `LYKOI_RETENTION_RESOLVED_DAYS` |
| Runs and import records | 30 days after they finished | `LYKOI_RETENTION_RUNS_DAYS` |
| Audit log | 365 days | `LYKOI_RETENTION_AUDIT_DAYS` |
| Entities and relationships no longer reported | 180 days after last seen | `LYKOI_RETENTION_ENTITIES_DAYS` |

Open findings go too. A vulnerability is only as true as the last scan that saw it, and an
alert from months ago should not keep adding risk. When a source has not reported for a while,
its page warns a week before its findings start to go: scan again to keep them. Risk is
recomputed after each clean-up.

Never removed, whatever their age: a finding that is evidence of an open incident, the demo's
data, and an entity with open findings, in an open incident or with a merge in its history.
