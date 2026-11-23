# 12. Prowler reports: what they mean in Lykoi

Date: 2026-11-21

## Status

Accepted. AWS and Kubernetes reports are read; the managed Prowler runner comes later (ADR 0003, 0006).

## Context

Prowler writes OCSF already (`--output-formats json-ocsf`): a JSON array of Detection Findings, one per check and resource, with `status_code` FAIL, PASS or MANUAL. A real report of a small Kubernetes cluster has 611 results: 128 FAIL, 469 PASS, 14 MANUAL. Four questions follow.

1. **What resolves a finding.** Trivy reports are the whole state of one image (ADR 0011). Prowler scans are often filtered (`--services`, `--region`, `--checks`), so a report is not the whole state of an account, and resolving by absence would close findings that are still there.
2. **What Kubernetes is.** ADR 0004 has `cloud_account` (an AWS account, Azure subscription or GCP project) and `cloud_resource`, but no cluster.
3. **What infrastructure as code is.** `prowler iac` reports files and lines of Terraform, not deployed things. Lykoi has no entity for a repository, and the report quotes source lines, which can hold secrets.
4. **What Lykoi keeps.** Each result carries the resource's full data (a pod's whole spec, with any environment values), compliance mappings, remediation and Prowler's risk text.

## Decision

- **FAIL becomes a finding; PASS resolves; MANUAL is skipped.** A FAIL is stored as an OCSF Compliance Finding (a failing check describes a state, like Wazuh SCA), keyed by Prowler's finding UID, which names provider, check, account, region and resource but not the status. A PASS with the same UID resolves the open finding and records the import job. Nothing is resolved by absence, so a filtered scan never closes what it did not look at. A FAIL that comes back reopens its finding.
- **The SDK gains `Connector.resolves(record)`:** the finding keys a record says are fixed. Any connector can use it; the core applies it during ingest.
- **AWS:** the account is a `cloud_account` (`aws_account_id`), each resource a `cloud_resource` (`aws_arn` when its UID is an ARN) that `belongs_to` the account. Account-level checks (a service off in a region, the password policy, the root user) carry a placeholder ARN such as `...:hub/unknown` or `...:recorder`; their findings go on the account, so a real report does not fill the inventory with resources that do not exist.
- **Kubernetes reuses the cloud kinds:** the cluster is a `cloud_account` and its objects (pods, roles, bindings, nodes) are `cloud_resource`s that `belong_to` it. Two strong identifier schemes join the SDK: `k8s_cluster` (the context name Prowler reports, so contexts must be unique across clusters Lykoi sees) and `k8s_uid` (the object's UID). Kubernetes findings count in the `cloud` risk domain. New entity kinds can come later if the portal needs them.
- **Infrastructure as code is refused for now,** with a clear error, until Lykoi has an entity for repositories. Azure, GCP and the other Prowler providers are refused too, until there is recorded data to test them against.
- **Kept:** the check ID and title, severity, resource type, name, namespace and region, the compliance mappings (framework and requirement IDs), remediation and risk text. **Dropped:** the resource's `data` (specs, tags, metadata), which can carry secrets and is not needed to act.
- **The problem key is the check** (`prowler:check:<check ID>`), never a framework, because one check maps to many frameworks and their order is not stable. Grouping checks from different tools by control stays open work (ADR 0009).
- **The file is read record by record:** a large organisation's report does not have to fit in memory.

## Consequences

- A resource that was deleted keeps its FAIL findings open, because nothing passes for it again. They stay until retention, or until a later rule resolves findings of resources the source no longer sees at all.
- Two clusters with the same context name merge. The connector documentation says so.
- Prowler's own Detection Finding becomes a Compliance Finding in Lykoi; the check, severity and mappings are unchanged.
