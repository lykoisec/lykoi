# 13. Managed runners in practice, starting with Trivy

Date: 2026-11-23

## Status

Accepted. Builds on [ADR 0003](0003-ingest-modes-and-managed-runners.md) (Managed mode) and [ADR 0006](0006-runner-tokens-per-connector.md) (runner tokens). The Trivy runner is built; the Prowler runner followed, with its credentials decided in [ADR 0014](0014-cloud-credentials-for-runners.md).

## Context

ADR 0003 says a runner is the tool's upstream image plus a small Lykoi entrypoint, that it runs the tool with typed parameters and never a shell command, and that it pushes results through the Import endpoint. Building the first one raised the details that ADR left open:

- The Trivy image has no Python, no `curl` and no `jq`. A shell entrypoint would have to validate parameters in shell, per tool.
- If the API sent the runner a ready-made argument list, the API would be a remote command channel, which is what typed parameters are meant to prevent.
- Trivy scans one image per run, and a source lists many images.
- A run can take minutes, and the runner can die halfway.

## Decision

### The image

- A runner image is `python:3.12-slim`, pinned by digest like the API image, with the tool's binary copied from its official image, also pinned by digest, plus the Lykoi runner client and the connector's package. Tools that are Python applications (Prowler) use their official image as the base instead.
- The runner client (`runners/client`, package `lykoi.runner`) is the same for every tool: poll for a job, check its parameters, run the tool, push the file. It talks to the public API only, like the portal and the CLI.

### Parameters, never commands

- The API sends a job's typed parameters (for Trivy, one image reference). The runner validates them with the connector's own model (`RunnerSpec.params`) and builds the argument list itself (`ManagedSource.build_argv`). The tool runs without a shell, with `--` before the target, so a value can never become an option.
- A managed source's settings are its runner parameters, validated by the same model when the source is saved.

### One job per target

- `ManagedSource.job_params(settings)` splits a source's settings into one job per target: a Trivy source with five images queues five jobs. Each job produces one file, which is the whole state of its image (ADR 0011), so a fixed CVE resolves on that image only.
- The worker schedules managed sources like Connect sources, from their `schedule_minutes`, and "Run now" queues the same jobs.

### The life of a job

1. **Claim.** `POST /v1/runner/jobs/next` gives the runner the oldest queued job of an enabled source of its connector, with a 15-minute lease.
2. **Heartbeat.** While the tool runs, the runner reports `running` every minute, which extends the lease. A job whose lease runs out goes back to the queue, and fails after three attempts, as worker jobs do.
3. **Result.** The runner pushes the file to `POST /v1/runner/jobs/{id}/results`. It is stored like an upload (ADR 0011) and the worker parses it under the same job, so a run is one row in the source's history. Or the runner reports `failed` with the reason, which the source shows.
4. **Timeout.** The runner stops the tool after `LYKOI_RUNNER_TIMEOUT_SECONDS` (default 1800) and reports it.

### Deployment

- Each runner is its own Compose service in the `runners` and `full` profiles, for example `docker compose --profile runners up -d`.
- An init step runs `python -m lykoi.api.admin ensure-runner-token trivy --output FILE`: it keeps a token that is still valid, or creates one and revokes the others. The file lives in a volume mounted read-only into that runner only.
- The runner needs outbound access to the registries it scans and to Trivy's vulnerability database (`ghcr.io/aquasecurity`), kept in a cache volume. It has no inbound ports, a read-only filesystem, no capabilities and no Docker socket: Trivy reads images straight from their registry.
- Private registries need credentials; they come later, stored encrypted and handed only inside a claimed job, as ADR 0006 says for cloud keys.

## Consequences

- One runner client for every tool; each new runner is a Dockerfile, a connector with `RunnerSpec` and `build_argv`, and a Compose service.
- Runner images carry Python and the connector package, a few tens of megabytes more than the bare tool, in exchange for one validated path from parameters to arguments.
- The API gains the three runner routes designed in ADR 0005 and 0006, and managed sources in `POST /v1/sources` and "Run now".
- The threat model gains the runner: a stolen runner token can claim jobs of its connector and push results for them, nothing else (ADR 0006), and pushed files go through the same parser as any upload.
