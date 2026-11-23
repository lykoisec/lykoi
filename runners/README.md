# runners

One container per scanner that Lykoi can run for you (Managed mode, [ADR 0003](../docs/adr/0003-ingest-modes-and-managed-runners.md) and [ADR 0013](../docs/adr/0013-managed-runners-in-practice.md)).

| Folder | What it is |
| --- | --- |
| `client/` | The runner client (`python -m lykoi.runner`), the same for every tool: claim a run through the public API, validate its typed parameters with the connector's model, build the argument list with the connector, run the tool without a shell, and push the file or report why it failed |
| `nuclei/` | The Nuclei runner image: Python, the client and the Nuclei connector, the `nuclei` binary copied from its official image, and one release of nuclei-templates checked against its SHA-256. All pinned; no updates at run time, no interactsh ([ADR 0016](../docs/adr/0016-nuclei-scans.md)) |
| `trivy/` | The Trivy runner image: Python, the client and the Trivy connector, plus the `trivy` binary copied from its official image. Both pinned by digest |
| `prowler/` | The Prowler runner image: Prowler's official image, pinned by digest, with the client and the Prowler connector in their own environment. Scans AWS accounts |

A runner is an API client with a token bound to its connector ([ADR 0006](../docs/adr/0006-runner-tokens-per-connector.md)). It has no database access, no inbound port and no Docker socket, and it never receives a command: only typed parameters, such as one image reference.

Settings, from the environment:

| Variable | Default | Meaning |
| --- | --- | --- |
| `LYKOI_RUNNER_CONNECTOR` | set by the image | Which connector this runner serves |
| `LYKOI_API_URL` | `http://api:8000` | The Lykoi API |
| `LYKOI_RUNNER_TOKEN_FILE` | `/run/lykoi/runner-token` | The runner token, written by `ensure-runner-token` |
| `LYKOI_RUNNER_POLL_SECONDS` | `5` | How often an idle runner asks for work; it doubles as its heartbeat |
| `LYKOI_RUNNER_TIMEOUT_SECONDS` | `1800` | How long one scan may take |

Only `PATH`, `HOME`, proxy and CA settings and the tool's own variables (`RunnerSpec.env_prefixes`: `TRIVY_*` for Trivy, `AWS_*` for Prowler, none for Nuclei) reach the tool; the token and other `LYKOI_` settings never do.

## AWS credentials for the Prowler runner

Lykoi never holds AWS credentials ([ADR 0014](../docs/adr/0014-cloud-credentials-for-runners.md)). The runner uses its environment's:

- **On AWS:** give the instance or task a role with the managed policies `SecurityAudit` and `ViewOnlyAccess`. On EC2 with IMDSv2, set the hop limit to 2 so containers reach it.
- **Elsewhere:** create a read-only profile (the same two policies) and add `deploy/runner-prowler-profile.yml`, which mounts `~/.aws` read-only and sets `AWS_PROFILE`:

  ```sh
  AWS_PROFILE=lykoi-readonly docker compose -f deploy/docker-compose.yml \
    -f deploy/runner-prowler-profile.yml --env-file deploy/.env --profile runners up -d
  ```

- **Other accounts:** create a read-only role there that trusts the runner's identity, and put its ARN (and external ID, if the trust policy asks for one) in the source's settings.

A failed run says why, for example that there are no credentials, or that the role cannot be assumed.

Adding a runner: give the connector a `RunnerSpec`, `job_params` if one source has several targets, `build_argv` (with `--` before any target, or the target as an option's value when the tool has no `--`, as Nuclei's `-u`; either way the job's validation refuses a target that starts with `-`) and, if useful, `failure_reason`; write a Dockerfile like `trivy/Dockerfile` (or `prowler/Dockerfile` for a tool that is a Python application); add the two Compose services.

## Getting results early

A runner runs `LYKOI_RUNNER_CONCURRENCY` scans at once (Compose sets 3 for Trivy and Nuclei, 2 for Prowler, whose scans take the most memory; up to 16). Connectors split a source into jobs that report as each one finishes: Trivy one per image, Nuclei one per target, Prowler one per listed region, or, for a whole account, a quick first look at `us-east-1`, where the account-wide IAM checks run, followed by the whole account. The first findings of a new source arrive in a minute or two, and the rest add up.

