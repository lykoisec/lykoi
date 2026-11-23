# Prowler fixtures

| File | What it is |
| --- | --- |
| `kubernetes-kind.ocsf.json` | A real `prowler kubernetes` report (Prowler 5.51.0) of a throwaway local `kind` cluster with a privileged pod and a service account bound to `cluster-admin`, trimmed to one result per failing check plus some passing and manual ones. Resource `data` is kept on three results and emptied on the rest. |
| `aws-account.ocsf.json` | A real `prowler aws` report (Prowler 5.51.0) of a small personal account, scanned with a read-only user (`SecurityAudit` and `ViewOnlyAccess`). Trimmed to one result per failing check, 30 passing and 3 manual. Anonymized: the account is `123456789012`, every name chosen by the account owner is `example-<type>-<n>`, the organization is `o-exampleorg` and the scan ID is zeroed; resource `data`, tags and labels are emptied. |
| `aws-upstream-example.ocsf.json` | Prowler's own example AWS output, `examples/output/example_output_aws.ocsf.json` at tag 5.51.0 of [prowler-cloud/prowler](https://github.com/prowler-cloud/prowler), Apache License 2.0, unchanged. Its values are placeholders such as `<account_uid>`. |
| `iac-terraform.ocsf.json` | Two failing results of a real `prowler iac` scan of example Terraform, with resource `data` emptied. Lykoi refuses IaC reports (ADR 0012); this proves it. |
