# 14. Cloud credentials for managed runners

Date: 2026-11-23

## Status

Accepted. Builds on [ADR 0006](0006-runner-tokens-per-connector.md) (runner tokens and job credentials) and [ADR 0013](0013-managed-runners-in-practice.md) (runners in practice). Decides the question ADR 0013 left for Prowler.

## Context

The Prowler runner scans AWS accounts. It needs credentials that can read the account's configuration. ADR 0006 allows a job to carry a source's read-only credentials, encrypted at rest and handed only to a runner of the right connector. For cloud accounts, that would mean long-lived access keys stored in Lykoi and sent through the job queue.

Cloud providers have a better answer: workload identity. An instance or task role on AWS, or a profile on the machine that runs the scanner, gives short-lived credentials that the provider rotates. AWS can also hand out credentials for another account: a role there trusts the scanner's identity, optionally with an external ID.

## Decision

- **Lykoi holds no cloud credentials.** The runner uses its environment's standard credential chain: on AWS, the instance or task role; elsewhere, a read-only profile mounted into the container (`deploy/runner-prowler-profile.yml` mounts `~/.aws` read-only and sets `AWS_PROFILE`).
- **Another account is a role, not a key.** A managed Prowler source may name a role ARN in that account, and an external ID if the role's trust policy asks for one. The runner assumes it with Prowler's `--role` and `--external-id`. Neither value is secret: an external ID guards against confused deputies; it is not a password.
- **The tool sees only its own variables.** A connector's `RunnerSpec.env_prefixes` lists them (`AWS_` for Prowler, `TRIVY_` for Trivy). The runner passes those, plus `PATH`, `HOME`, proxies and CA settings, and nothing else; Lykoi's settings and the runner token never reach the tool.
- **Read-only is the operator's job, and the docs say how.** Use the AWS managed policies `SecurityAudit` and `ViewOnlyAccess`, nothing more.
- **Managed runs scan AWS.** Kubernetes stays Import: a runner in another network cannot reach most clusters, and a kubeconfig is a credential this decision keeps out of Lykoi. Azure and GCP come with their own connectors' support (ADR 0012).
- **Stored keys stay possible later**, under ADR 0006's rules, for installs that can use neither a role nor a profile. They are not built now.

## Consequences

- A leaked Lykoi database or API token gives no cloud access. A leaked runner container does, for as long as its short-lived credentials last, and only to what its role allows.
- One runner reaches one set of accounts: those its own identity can read or assume a role in. Installs with accounts under different identities run more than one runner, or use cross-account roles.
- Setting up is one step more than pasting keys: a role or a profile. The portal shows the runner's state; the deploy README and `runners/README.md` show the setup.
- Prowler's own image is the runner's base (ADR 0013). It runs as user 10001, like the API and the Trivy runner, so it can read the token the API writes. Prowler's environment stays as shipped; only its home becomes readable.
