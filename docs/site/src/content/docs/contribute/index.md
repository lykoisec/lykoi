---
title: Contribute
description: Where to start if you want to change Lykoi or add a source.
sidebar:
  order: 1
---

Contributions are welcome. Start with
[CONTRIBUTING.md](https://github.com/lykoisec/lykoi/blob/main/CONTRIBUTING.md): it sets up the environment and explains the
conventions. External contributions need a signed
[Contributor Licence Agreement](https://github.com/lykoisec/lykoi/blob/main/docs/CLA.md), which takes one comment on your
first pull request.

- [Architecture](https://github.com/lykoisec/lykoi/blob/main/docs/ARCHITECTURE.md): layers, components and design rules.
- [Architecture decision records](https://github.com/lykoisec/lykoi/blob/main/docs/adr/): why Lykoi works the way it does.
- [Roadmap](https://github.com/lykoisec/lykoi/blob/main/docs/ROADMAP.md) and [what will always be open source](https://github.com/lykoisec/lykoi/blob/main/docs/OPEN-CORE.md).

## Add a source

Each source is a small, independent connector under `connectors/`, tested against recorded
data. If the tool you use is missing, open a
[new connector issue](https://github.com/lykoisec/lykoi/issues/new/choose) first.

## Add a runner

To let Lykoi run a scanner:

1. Give the connector a `RunnerSpec`, `job_params` if one source has several targets, and
   `build_argv`. Put `--` before any target, or pass the target as an option's value when
   the tool has no `--`, as Nuclei's `-u`. Either way, the job's validation refuses a target
   that starts with `-`.
2. If useful, add `failure_reason`, and a `check` for tools that need credentials.
3. Write a Dockerfile like `runners/trivy/Dockerfile`, or `runners/prowler/Dockerfile` for a
   tool that is a Python application.
4. Add the two Compose services: the runner and its token.

## Report a vulnerability

Follow [SECURITY.md](https://github.com/lykoisec/lykoi/blob/main/SECURITY.md). Do not open a public issue.
