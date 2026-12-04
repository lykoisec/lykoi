---
title: Findings
description: Findings grouped into problems, and what each problem page tells you.
sidebar:
  order: 3
---

**Findings** shows problems, not raw findings: one row per CVE, check or detection rule, with
the entities it is on and how often it happened
([Findings and problems](/concepts/findings/)). The worst come first, then those on the most
entities.

![The findings list in the demo: problems grouped by CVE, check or rule, with their worst severity, affected entities and occurrences](../../../assets/portal/findings.png)

- **Period:** the last 24 hours, 7 days or 30 days.
- **Filters:** severity, status, source and entity kind.
- **Search** by title, CVE, rule or check ID.
- **Exploited** marks a CVE that CISA lists as exploited in the wild.

## A problem

![The problem page for CVE-2023-4911: what it is, why it matters here, how to fix it, and the 16 hosts it is open on](../../../assets/portal/problem.png)

A problem page says **what it is**, **why it matters here** and **how to fix it**, with the
source's references. Below, **Affected entities** lists where it is open, and
**Source findings** lists each finding as the source reported it. A finding has its own page,
with the record the source sent.
