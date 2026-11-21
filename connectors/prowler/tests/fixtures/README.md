# Prowler fixtures

| File | What it is |
| --- | --- |
| `kubernetes-kind.ocsf.json` | A real `prowler kubernetes` report (Prowler 5.51.0) of a throwaway local `kind` cluster with a privileged pod and a service account bound to `cluster-admin`, trimmed to one result per failing check plus some passing and manual ones. Resource `data` is kept on three results and emptied on the rest. |
| `aws-upstream-example.ocsf.json` | Prowler's own example AWS output, `examples/output/example_output_aws.ocsf.json` at tag 5.51.0 of [prowler-cloud/prowler](https://github.com/prowler-cloud/prowler), Apache License 2.0, unchanged. Its values are placeholders such as `<account_uid>`. |
| `iac-terraform.ocsf.json` | Two failing results of a real `prowler iac` scan of example Terraform, with resource `data` emptied. Lykoi refuses IaC reports (ADR 0012); this proves it. |
