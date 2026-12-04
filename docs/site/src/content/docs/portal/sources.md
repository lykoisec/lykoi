---
title: Sources and runners
description: Add a source, see what it collected, and check the runners.
sidebar:
  order: 5
---

**Sources** lists where Lykoi gets its data, errors first. A source in error says what went
wrong in plain words, such as a refused user or an address that does not answer.

![The sources page in the demo: five sources with their mode, status, last run and open findings, and the runners below](../../../assets/portal/sources.png)

## Add a source

**Add source** lists the connectors this install has. Each one offers the ways it can work
([Sources and how data arrives](/concepts/sources/)):

- **Connect:** fill in the tool's address and a read-only user. **Test connection** checks
  them before saving.
- **Import:** upload a results file, and keep sending new ones from the tool or a script.
- **Let Lykoi run it:** choose what to scan and a schedule, and a runner does it.

Credentials are stored encrypted and never shown again. [Sources](/sources/wazuh/) has a page
per tool with what it needs.

## A source

A source page shows its open findings, the entities it names, its schedule and its last good
run, then each run with its records and result, and its configuration.
**Collect now** or **Run now** starts a run at once. **Settings** changes the source, pauses
it, or deletes it. Deleting a source removes its findings and their risk.

Findings that no scan has confirmed for 30 days are removed, so a source that stops working
warns you before its findings go ([Findings and problems](/concepts/findings/)).

## Runners

Below the sources, each [runner](/sources/runners/) shows whether it is connected. If it is not,
it says why, and what to do.
