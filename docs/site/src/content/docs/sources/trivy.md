---
title: Trivy
description: Vulnerabilities in container images, imported or scanned by Lykoi.
sidebar:
  order: 3
---

Reads the JSON report of `trivy image` (Trivy 0.50 or newer, tested with 0.77.0), in two modes:

- **Import:** the report is uploaded to Lykoi, from the portal, a CI job or the CLI ([ADR 0011](https://github.com/lykoisec/lykoi/blob/main/docs/adr/0011-import-file-storage.md)).
- **Managed:** list the images to scan (`images`, separated by commas in the portal); Lykoi's Trivy runner scans one image per job, on the source's schedule or with "Run now", and sends the report back ([ADR 0013](https://github.com/lykoisec/lykoi/blob/main/docs/adr/0013-managed-runners-in-practice.md), [Runners](/sources/runners/)). Image references are checked before anything runs, and go to Trivy after `--`, so they can never become options.

```sh
trivy image --format json --output report.json IMAGE
gzip report.json   # optional: Lykoi accepts gzip, and JSON shrinks about tenfold
```

| In the report | In Lykoi |
| --- | --- |
| The image | A `container_image` entity, identified by its registry digest (`RepoDigests`), or by its image ID for a local build, and named by its tag |
| Each vulnerability | An OCSF Detection Finding with the CVE and CVSS, advisory aliases (GHSA and others), the package, installed and fixed versions, and the fix as remediation |

- **Problems:** a CVE is one problem across images and tools. A vulnerability without a CVE yet (a GHSA, a Debian `TEMP-` ID) is grouped by that advisory ID ([ADR 0009](https://github.com/lykoisec/lykoi/blob/main/docs/adr/0009-finding-problems.md)).
- **What a report resolves:** a report is the whole state of its image. When the next report of the same image no longer lists a vulnerability, its finding is resolved; other images are left alone.
- **Limits:** only `trivy image` reports (`ArtifactType: container_image`). Filesystem, repository and Kubernetes reports are refused with a clear error, for now. Misconfiguration and secret results in the same report are ignored.

Untrusted input: the report is parsed as JSON only and every string in it stays data.


## Let Lykoi run it

Start the runners with the rest of Lykoi:

```sh
docker compose -f deploy/docker-compose.yml --env-file deploy/.env --profile runners up -d
```

Then, in the portal, add Trivy, answer **No, let Lykoi run it** and list the images to scan,
separated by commas. Lykoi queues one scan per image on the schedule you set, or at once with
**Run now**. The runner pulls each image straight from its registry, scans it and sends the
report back.

- The runner needs outbound access to the registries it scans and to `ghcr.io`, where Trivy's
  vulnerability database lives (kept in the `trivy-cache` volume). Public registries only for
  now.
- A scan stops after `LYKOI_RUNNER_TIMEOUT_SECONDS` (default 1800).
