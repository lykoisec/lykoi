---
title: Incidents and rules
description: How Lykoi joins signals from different tools into one incident, and explains why.
sidebar:
  order: 4
---

An **incident** is a story that only shows when you look across tools: a brute force seen
by Wazuh, then a login, then a new SSH key, on a host Trivy says is vulnerable and Prowler
says faces the internet. Lykoi opens one when findings match a **rule**.

## Rules

A rule is written against OCSF and the graph, never against one tool's rule numbers. It looks
for MITRE ATT&CK techniques, severities, the roles of entities and the paths between them, so a
rule written for Wazuh works for any detection source that reports the same technique
([ADR 0010](https://github.com/lykoisec/lykoi/blob/main/docs/adr/0010-correlation-and-risk.md)).

There are two kinds:

- **Sequences** of events in time on the same host: a brute force, then access, then
  persistence.
- **Paths** in the graph: something the internet reaches, and what it leads to.

| Rule | It matches | Severity |
| --- | --- | --- |
| Access after brute force | A successful login on a host from an address that tried to guess credentials on that host in the hour before | High |
| Persistence after access | After that access, accounts created or changed, or SSH keys added, on the same host within the hour | Critical |
| Access to a vulnerable host | That access, on a host with an open High or Critical vulnerability | Critical |
| Brute force on an exposed service | Repeated attempts to guess credentials against a host that exposes a listening service, with no access yet | Medium |
| Access from a known malicious address | A successful login from an address a threat intelligence feed lists as malicious | Critical |
| Exploited vulnerability exposed to the internet | Something the internet reaches has a vulnerability that CISA lists as exploited, on it or in the image it runs | Critical |
| Administrator rights without MFA | An account without MFA reaches administrator rights, directly, through a group or through a role it can assume | Critical |
| Exposed to the internet with administrator rights | Something the internet reaches runs as a role with administrator rights | High |

Rules are code with tests on recorded data. Adding one is a pull request.
[Correlation rules](/reference/rules/) lists each one with its ID and what to do about it.

## One incident, not many

An incident is keyed by its rule, the host or entity it is about, and the window it started
in. More matches inside that window add to the same incident instead of opening another. When
the same evidence also meets another rule, the incident says so ("The same evidence also
meets: Access after brute force"), and the most urgent one leads.

## Why Lykoi grouped this

Every incident explains itself, as data:

- the rule, and what it looks for;
- each condition it met, in the order the evidence began, with the findings, their sources and
  their times; repeats read as one line ("6 times: Guessing credentials from 203.0.113.45");
- for a path rule, the path itself, hop by hop;
- the entities, with their role;
- what to do next.

## Life of an incident

An incident is **open**, **acknowledged** or **resolved**. A person acknowledges or resolves
it, and can undo that.

It also resolves on its own, and says what resolved it:

- **A path that no longer exists:** a path incident resolves when the path that made it is
  gone, for example when the role loses `AdministratorAccess`.
- **What it found is fixed:** when every state finding in it is resolved, and no new event has
  joined it for 7 days.
- **An attack that went quiet:** an attack (brute force, access, persistence, a login from a
  listed address) resolves after 7 days with no new activity. The host's vulnerabilities and a
  feed still listing the address do not keep it open: they stay open as findings of their own,
  and the incident says which.

New activity reopens it.
