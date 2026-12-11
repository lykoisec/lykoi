---
title: Prowler
description: AWS and Kubernetes findings from Prowler, imported or scanned by Lykoi.
sidebar:
  order: 2
---

Reads `json-ocsf` reports from Prowler 5 (tested with 5.54.0; the recorded fixtures come from 5.51.0), in two modes:

- **Import:** upload a report from the portal, a CI job or the CLI ([ADR 0011](https://github.com/lykoisec/lykoi/blob/main/docs/adr/0011-import-file-storage.md)). AWS and Kubernetes.
- **Managed:** Lykoi's Prowler runner scans an AWS account on a schedule ([ADR 0013](https://github.com/lykoisec/lykoi/blob/main/docs/adr/0013-managed-runners-in-practice.md)), with credentials from where it runs, never stored in Lykoi ([ADR 0014](https://github.com/lykoisec/lykoi/blob/main/docs/adr/0014-cloud-credentials-for-runners.md)). Settings: the regions (empty scans all enabled ones), and optionally a role to assume in another account, with its external ID. See [Runners](/sources/runners/).

```sh
prowler aws --output-formats json-ocsf --output-directory . --output-filename report
prowler kubernetes --output-formats json-ocsf --output-directory . --output-filename report
gzip report.ocsf.json   # optional: Lykoi accepts gzip
```

| In the report | In Lykoi |
| --- | --- |
| FAIL | An OCSF Compliance Finding titled `Failed: <check title>` (Prowler's titles state what should be true): the check, severity, status detail, resource, compliance mappings (framework and requirement), remediation and risk |
| PASS | Resolves the open finding for the same check on the same resource. The resource is still inventory: it joins the graph like a failing one |
| MANUAL | Skipped: a person has to check it |
| AWS account | A `cloud_account` (`aws_account_id`) |
| AWS resource with an ARN | An entity of the kind it is (`aws_arn`): IAM users, groups, roles and policies; EC2 instances as hosts; Lambda functions and ECS services as workloads; buckets, databases, tables and queues as data stores; VPCs and subnets as networks; load balancers as services; anything else a `cloud_resource`. It `belongs_to` its account, except AWS-managed policies, which belong to none |
| AWS account-level check (a service off in a region, the password policy, the root user) | A finding on the account. Prowler gives these a placeholder ARN such as `...:hub/unknown`, which names no resource |
| Kubernetes cluster | A `cloud_account` (`k8s_cluster`, the context name) |
| Kubernetes object | Pods and controllers as workloads, nodes as hosts, roles as roles, service accounts as users, the rest as `cloud_resource` (`k8s_uid`); each `belongs_to` its cluster |

Why it works this way is in [ADR 0012](https://github.com/lykoisec/lykoi/blob/main/docs/adr/0012-prowler-reports.md):

- **Filtered scans are safe.** Nothing is resolved because it is missing from a report, only by a PASS, so `--services`, `--region` or `--checks` never close findings the scan did not look at. The flip side: findings of a deleted resource stay open until retention.
- **One problem per check** (`prowler:check:<check ID>`), whatever frameworks it maps to.
- **Resource data gives the graph, then is dropped** ([ADR 0015](https://github.com/lykoisec/lykoi/blob/main/docs/adr/0015-context-graph.md)). Prowler includes each resource's full data (a pod's spec with its environment, an instance's user data, policy documents). While parsing, `graph.py` reads only identifiers and the relationships they name, and nothing else is stored:

  | Resource | Relationships |
  | --- | --- |
  | IAM user, group, role | `has_policy` for each attached policy; group members `member_of` it |
  | IAM role | `can_assume` from each user, role or account its trust policy allows; trusted AWS services, and a trust of anyone, are kept as facts |
  | EC2 instance | `has_ip` (a private address in its subnet, a public one global), `in_network` its subnet, `protected_by` its security groups, its public DNS name `resolves_to` its public address; instance ID, private DNS name and short host name as identifiers, so a Wazuh agent on it is suggested as the same host |
  | Lambda, ECS, RDS, load balancer | `protected_by` their security groups, `in_network` their subnets; a load balancer's DNS name `resolves_to` it |
  | VPC | each VPC in use or made on purpose, its subnets `part_of` it (unused default VPCs are left out) |
  | Kubernetes pod | `runs_on` its node, `runs_as` its service account, `runs_image` each container's image (by name, until a source reports the digest), `has_ip` its address in the cluster |

  Prowler's data does not say which role an instance profile or a function uses. In Managed mode, the runner adds it: after Prowler, a short script (`aws_context.py`, run with the Prowler image's own Python and boto3) makes three read-only calls with the same credentials, all in `SecurityAudit`: `ec2:DescribeInstances`, `iam:ListInstanceProfiles` and `lambda:ListFunctions`. It appends to the report one record per instance or function that runs as a role, with ARNs and IDs only, and the connector turns it into `runs_as`. If a call is refused, the scan still counts, without those links. Imported reports have no such records, unless they were made the same way.

  Prowler's data also does not say which targets a load balancer sends to, or whom a Kubernetes binding grants a role; Lykoi does not guess them.
- **Context names must be unique.** Two clusters reported under the same Kubernetes context name become one entity.
- **Not supported yet:** infrastructure as code (`prowler iac`), Azure, GCP and the other providers. Their reports are refused with a clear message.

Untrusted input: the report is read as JSON only, one result at a time, and every string in it stays data.

## Let Lykoi run it

Start the runners with the rest of Lykoi (`--profile runners`, or `full`). The Prowler runner
needs read-only AWS credentials from where it runs: [Runners](/sources/runners/#aws-credentials-for-the-prowler-runner)
shows how. Lykoi never stores them.

Then, in the portal, add Prowler and answer **No, let Lykoi run it**. Leave the regions empty
to scan every enabled region, or list some. To scan another account, give a read-only role
there that the runner can assume.

- A scan of every region takes a few minutes for a small account and longer for a large one.
  It stops after `LYKOI_PROWLER_TIMEOUT_SECONDS` (default 7200).
- Prowler only reads. AWS does not charge for these read calls.
- If the runner has no credentials, or they are refused, the source's page says **Can't scan**
  and why.
- Kubernetes clusters are scanned by importing Prowler's reports (`prowler kubernetes`), not by
  the runner.
