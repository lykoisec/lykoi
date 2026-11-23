# runners

One container per scanner that Lykoi can run for you (Managed mode, [ADR 0003](../docs/adr/0003-ingest-modes-and-managed-runners.md) and [ADR 0013](../docs/adr/0013-managed-runners-in-practice.md)).

| Folder | What it is |
| --- | --- |
| `client/` | The runner client (`python -m lykoi.runner`), the same for every tool: claim a run through the public API, validate its typed parameters with the connector's model, build the argument list with the connector, run the tool without a shell, and push the file or report why it failed |
| `trivy/` | The Trivy runner image: Python, the client and the Trivy connector, plus the `trivy` binary copied from its official image. Both pinned by digest |

A runner is an API client with a token bound to its connector ([ADR 0006](../docs/adr/0006-runner-tokens-per-connector.md)). It has no database access, no inbound port and no Docker socket, and it never receives a command: only typed parameters, such as one image reference.

Settings, from the environment:

| Variable | Default | Meaning |
| --- | --- | --- |
| `LYKOI_RUNNER_CONNECTOR` | set by the image | Which connector this runner serves |
| `LYKOI_API_URL` | `http://api:8000` | The Lykoi API |
| `LYKOI_RUNNER_TOKEN_FILE` | `/run/lykoi/runner-token` | The runner token, written by `ensure-runner-token` |
| `LYKOI_RUNNER_POLL_SECONDS` | `5` | How often an idle runner asks for work; it doubles as its heartbeat |
| `LYKOI_RUNNER_TIMEOUT_SECONDS` | `1800` | How long one scan may take |

Only `PATH`, `HOME`, proxy and CA settings and the tool's own variables (for Trivy, `TRIVY_*`) reach the tool; the token and other `LYKOI_` settings never do.

Adding a runner: give the connector a `RunnerSpec`, `job_params` if one source has several targets, `build_argv` (with `--` before any target) and, if useful, `failure_reason`; write a Dockerfile like `trivy/Dockerfile`; add the two Compose services.
