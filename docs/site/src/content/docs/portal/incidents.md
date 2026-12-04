---
title: Incidents
description: Read an incident, see why Lykoi opened it, and acknowledge or resolve it.
sidebar:
  order: 2
---

**Incidents** lists what Lykoi opened by joining findings from different tools, the most severe
first. Filter it by status and severity. How rules work is in
[Incidents and rules](/concepts/incidents/), and every rule is in
[Correlation rules](/reference/rules/).

## Why Lykoi grouped this

An incident page explains itself:

![An incident in the demo: persistence after access on web-prod-03, with the rule, the conditions it met and the findings behind each one](../../../assets/portal/incident.png)

- **The rule** and what it looks for, and other rules the same evidence also meets.
- **Each condition** it met, in the order the evidence began: the findings, their sources and
  times. Repeats read as one line, with **Show all** to list them.
- **Entities:** every host, address, user or resource involved, with its role: actor,
  affected or target.
- **What to do next**, from the rule.

A rule over the graph also shows **the path**, hop by hop:

![An incident from a path: a web shop on the internet reaches web-prod-03, which runs as a role with AdministratorAccess](../../../assets/portal/path-incident.png)

## Acknowledge and resolve

With `incidents:write`:

- **Acknowledge incident** says someone is on it. It stays in the list.
- **Resolve incident** closes it. It leaves the default list, and you can reopen it.

Lykoi also resolves incidents on its own, and says why: when the path is gone, when its
findings are fixed, or when an attack went quiet for 7 days. New activity reopens them.
