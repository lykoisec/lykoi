# 6. Runner tokens per connector, created at install

Date: 2026-11-20

## Status

Accepted. Partially supersedes [ADR 0003](0003-ingest-modes-and-managed-runners.md) (runner tokens) and [ADR 0005](0005-api-conventions.md) (the `runner` scope).

## Context

ADR 0003 and ADR 0005 bind each runner token to one source. That has two costs:

- **Setup needs a copy step.** Every time someone creates a managed source in the portal, they would have to create a runner token, copy it to the server and restart the runner. The first-run assistant is meant to be a few questions, with nothing to copy ([ADR 0003](0003-ingest-modes-and-managed-runners.md), "easy to try").
- **It does not match how runners are deployed.** There is one runner container per tool (Prowler, Trivy, Nuclei), not one per source. A Prowler runner that scans two AWS accounts is one container serving two sources.

While designing the portal's first-run assistant, we decided the runner should already be running and authenticated when the user reaches the assistant. The assistant only shows whether the runner is connected and when it was last heard from.

## Decision

### One token per runner, bound to its connector

- A runner token belongs to one **connector** (`prowler`, `trivy`, `nuclei`), not to one source.
- With the `runner` scope, it can claim queued jobs for **any enabled source of its connector**, report their status and push their results through the Import endpoint. It has no other permission, as before.
- Each job carries everything the runner needs for its source: typed parameters (targets, regions, schedule) and, when the source uses keys, its read-only credentials. Credentials stay encrypted at rest and leave the API only inside a job claimed by a runner of the right connector.

### Created at install, never shown

- The deployment creates one runner token per runner when Lykoi is installed. With Docker Compose, an init step runs `python -m lykoi.api.admin create-runner-token CONNECTOR` and writes the token to a secret file mounted only into that runner's container. The Helm chart will do the same with one Kubernetes Secret per runner.
- The token never appears in the portal, the logs or the Compose file. The portal lists runner tokens on the Tokens page (name, connector, last used) and can revoke them, but it cannot reveal or create them. `POST /v1/tokens` rejects `kind: runner`.
- Rotation is a server task: `python -m lykoi.api.admin rotate-runner-token CONNECTOR` writes a new secret file and revokes the old token; the runner picks up the new one on restart.

### Runner liveness

- Every authenticated runner call updates its token's `last_used_at`. An idle runner keeps polling for jobs, so `last_used_at` doubles as a heartbeat.
- The API exposes this per connector (for example `GET /v1/runners`, or `runner_last_seen_at` on `SourceOut`), so the portal can say "Prowler runner connected, last heartbeat 18 s ago" or "Prowler runner isn't running" before the user creates a managed source.
- Connected is not enough (2026-12-01): a Prowler runner with no AWS credentials answered every poll, and only its first scan failed. A connector may declare a fixed readiness command (`RunnerSpec.check`, for Prowler `sts:GetCallerIdentity`). The runner runs it at start and every 15 minutes and reports through `POST /v1/runner/state`; `GET /v1/runners` returns the `problem` and `checked_at`, and the portal shows "Can't scan" with the reason.

### Out of scope

Runners on another host or cluster, outside the Lykoi deployment, will need a different way to get their token, such as a one-time enrolment code. That gets its own ADR when remote runners are planned.

## Consequences

- The first-run assistant and the Sources page have no copy step for managed sources: create the source, see the runner status, run.
- A leaked runner token now reaches every source of its connector, not one. We accept this for a single-organisation install. It is limited by: the token lives only in that runner's container; it can only claim jobs and push results; job credentials are read-only; every call is audited; the token can be revoked from the portal and rotated on the server.
- API changes, made through the OpenAPI schema first:
  - `TokenOut`, `TokenCreated` and `Me` get `connector` for runner tokens; `source_id` is removed from them.
  - `POST /v1/tokens` accepts only `kind: user`.
  - `POST /v1/runner/jobs/next` returns the next job for any enabled source of the token's connector.
  - A way to read runner liveness per connector, as above.
- The admin CLI gains `create-runner-token` and `rotate-runner-token`.
- The Compose file gains an init step and one secret per runner.
- `docs/ARCHITECTURE.md` and the `runner` row of the scope table in ADR 0005 now point to this ADR.
