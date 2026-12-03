---
title: Sources and how data arrives
description: Connect, Import and Managed, the three ways a tool's data reaches Lykoi.
sidebar:
  order: 1
---

A **source** is one tool Lykoi learns from: a Wazuh deployment, an AWS account scanned by
Prowler, a list of images for Trivy. Every source is optional. Lykoi never replaces the tool:
it reads what the tool knows and links it to what the other tools know.

## Three ways in

| Mode | Who runs the tool | How the data arrives | Used by |
| --- | --- | --- | --- |
| **Connect** | You | Lykoi reads the tool's API on a schedule | Wazuh, threat intelligence |
| **Import** | You, or your CI | You upload the tool's results file to Lykoi | Prowler, Trivy, Nuclei |
| **Managed** | Lykoi | A runner runs the scanner and sends the results file back | Prowler, Trivy, Nuclei |

The rest of Lykoi never knows which mode a record came from: an imported Trivy report and one
from Lykoi's runner become the same findings ([ADR 0003](https://github.com/lykoisec/lykoi/blob/main/docs/adr/0003-ingest-modes-and-managed-runners.md)).

## Connect

Lykoi holds the tool's address and a read-only user, with the password encrypted. It collects
on the source's schedule, every 15 minutes by default, and at once with **Collect now**.
Wazuh alerts also have a live pass: every 30 seconds Lykoi reads only the alerts that are new,
so an attack reaches correlation within a minute ([ADR 0021](https://github.com/lykoisec/lykoi/blob/main/docs/adr/0021-collection-cadence.md)).

## Import

Upload a results file from the portal, a CI job or the API. Lykoi accepts it gzipped, keeps it
until it is parsed, and parses it in the background
([ADR 0011](https://github.com/lykoisec/lykoi/blob/main/docs/adr/0011-import-file-storage.md)). A file is read as data only: nothing in it can
run.

## Managed

Lykoi runs the scanner for you, on a schedule or with **Run now**. Each scanner has its own
container, a [runner](/sources/runners/), which asks Lykoi's API for work, runs the tool with
typed parameters, and pushes the results back like an import.

A runner has no database access, no inbound port and no Docker socket, and it never receives
a command: only parameters such as one image reference. Cloud credentials stay where the runner
runs and never reach Lykoi ([ADR 0014](https://github.com/lykoisec/lykoi/blob/main/docs/adr/0014-cloud-credentials-for-runners.md)).

## A source's status

Each source shows whether its last run worked, when it ran, and what it brought. A source in
error says why, in words, on its page and on the overview. A source tagged **Demo data** is
never read.
