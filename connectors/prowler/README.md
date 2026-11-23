# Prowler connector

Reads `json-ocsf` reports from Prowler 5 (tested with 5.51.0), in two modes:

- **Import:** upload a report from the portal, a CI job or the CLI ([ADR 0011](../../docs/adr/0011-import-file-storage.md)). AWS and Kubernetes.
- **Managed:** Lykoi's Prowler runner scans an AWS account on a schedule ([ADR 0013](../../docs/adr/0013-managed-runners-in-practice.md)), with credentials from where it runs, never stored in Lykoi ([ADR 0014](../../docs/adr/0014-cloud-credentials-for-runners.md)). Settings: the regions (empty scans all enabled ones), and optionally a role to assume in another account, with its external ID. See `runners/README.md`.

```sh
prowler aws --output-formats json-ocsf --output-directory . --output-filename report
prowler kubernetes --output-formats json-ocsf --output-directory . --output-filename report
gzip report.ocsf.json   # optional: Lykoi accepts gzip
```

| In the report | In Lykoi |
| --- | --- |
| FAIL | An OCSF Compliance Finding titled `Failed: <check title>` (Prowler's titles state what should be true): the check, severity, status detail, resource, compliance mappings (framework and requirement), remediation and risk |
| PASS | Resolves the open finding for the same check on the same resource |
| MANUAL | Skipped: a person has to check it |
| AWS account | A `cloud_account` (`aws_account_id`) |
| AWS resource with an ARN | A `cloud_resource` (`aws_arn`) that `belongs_to` its account |
| AWS account-level check (a service off in a region, the password policy, the root user) | A finding on the account. Prowler gives these a placeholder ARN such as `...:hub/unknown`, which names no resource |
| Kubernetes cluster | A `cloud_account` (`k8s_cluster`, the context name) |
| Kubernetes object (pod, role, binding, node) | A `cloud_resource` (`k8s_uid`) that `belongs_to` its cluster |

Why it works this way is in [ADR 0012](../../docs/adr/0012-prowler-reports.md):

- **Filtered scans are safe.** Nothing is resolved because it is missing from a report, only by a PASS, so `--services`, `--region` or `--checks` never close findings the scan did not look at. The flip side: findings of a deleted resource stay open until retention.
- **One problem per check** (`prowler:check:<check ID>`), whatever frameworks it maps to.
- **Resource data is dropped.** Prowler includes each resource's full data (a pod's spec, with its environment); Lykoi keeps only what identifies the resource.
- **Context names must be unique.** Two clusters reported under the same Kubernetes context name become one entity.
- **Not supported yet:** infrastructure as code (`prowler iac`), Azure, GCP and the other providers. Their reports are refused with a clear message.

Untrusted input: the report is read as JSON only, one result at a time, and every string in it stays data.

Fixtures and their provenance are listed in [`tests/fixtures/README.md`](tests/fixtures/README.md).
