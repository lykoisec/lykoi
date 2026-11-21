# 9. Grouping findings into problems

Date: 2026-11-21

## Status

Accepted. The rules below are in `core/src/lykoi/core/problems.py`; the open work at the end is planned, not built.

## Context

Sources report the same thing many times. In a real Wazuh lab, one rootcheck rule produced 8,800 of 8,888 findings; one CVE shows up once per host that has the package. A list of findings is noise. People need one row per thing to fix or investigate, with how much of the estate it touches (portal spec D7, gap G31).

This is not correlation. A problem gathers repeats of the same thing. An incident (still to come) gathers different things that tell one story: a brute force, a CVE on the same host, an IP known to threat intelligence.

## Decision

### A problem key per finding, from OCSF alone

When a finding is stored, the core computes a **problem key** from its normalised OCSF record, without knowing which connector produced it beyond its name. Findings with the same key are one problem. The rules apply in order:

| The finding has | Key | Example |
| --- | --- | --- |
| a CVE (`vulnerabilities[0].cve.uid`) | `cve:` and the CVE, upper case | `cve:CVE-2024-6387` |
| a compliance check (`compliance.checks[0]`) | connector, standard, check | `wazuh:check:cis_ubuntu24-04:28500` |
| a detection rule (`finding_info.analytic.uid`) | connector, rule | `wazuh:rule:40112` |
| none of these | connector and the finding's own ID | a problem of one finding |

- A CVE is the same thing to fix whatever tool saw it, so its key has no connector: Trivy and Wazuh findings for one CVE are one problem.
- Checks and rules are named by each tool, so their keys include the connector. A Wazuh SCA check and a Prowler check never merge on their ID alone.
- The problem's title is the most recent finding's; its severity is the worst; it counts entities with the `affected` role only.

The key is stored with the finding (`findings.problem_key`, indexed), so listing problems is one grouped query.

### Changing the rules

The rules are a pure function, `problem_of(ocsf, connector, dedup_key)`. When they change:

1. Golden tests (`core/tests/test_core_problems.py`) compare the keys of recorded source data with an expected list per source. A rule change shows up there as a diff of which findings join or leave which problems, and that diff is reviewed before the change is accepted. This is how grouping quality is measured: there is no labelled data set beyond these recordings.
2. `python -m lykoi.core.problems recompute` recalculates the stored keys with the current rules. Run it after an upgrade that changes them. Migration 0005 back-filled the first keys in SQL; later changes use this command, so SQL and Python cannot drift apart again.

### Known limits

Each is planned with the connector that brings the data to test it:

| Limit | Effect today | Plan | With |
| --- | --- | --- | --- |
| Only the first CVE of a finding counts | A finding with three CVEs joins one problem, not three | A finding can belong to several problems (a link table instead of a column) | Trivy (F3) |
| Advisory IDs are not linked to CVEs | GHSA, RHSA, USN or OSV IDs never join their CVE's problem | Store the aliases sources already send (Trivy, OSV) and key on the CVE when one is known. Partly done with Trivy: a finding with a CVE keys on it, and one without (GHSA, Debian `TEMP-`) keys on `advisory:<ID>`, so it is one problem across images. Still open: an advisory key does not join its CVE's problem when another source names the CVE | Trivy (F3), OSV |
| Local detection rules share a key across deployments | Rule 100200 from two Wazuh deployments is one problem, though each team wrote its own | Add the source instance to the key for local rules (Wazuh: 100000 and above) | Second Wazuh source, or now if needed |
| Checks from different tools never meet | A Prowler check and a Wazuh SCA check for the same CIS control are two problems | Key on standard and control (`compliance.requirements`, `compliance.control`) when two sources declare the same control | Prowler (F2) |
| The title follows the latest finding | A source that renames a rule renames the problem | Acceptable; revisit if it confuses people | |

Later, if rules are not enough, people could merge and split problems by hand, recorded and reversible, as with entities (ADR 0004).

## Consequences

- One row per CVE, check or rule; noise becomes visible and countable.
- Grouping is explainable: the key says why two findings are together.
- Rule changes need a recompute of stored keys, and the golden tests make their effect visible before they ship.
