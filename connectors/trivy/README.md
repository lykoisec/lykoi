# Trivy connector

Reads the JSON report of `trivy image` (Trivy 0.50 or newer, tested with 0.76.2). Import mode: the report is uploaded to Lykoi, from the portal, a CI job or the CLI ([ADR 0011](../../docs/adr/0011-import-file-storage.md)).

```sh
trivy image --format json --output report.json IMAGE
gzip report.json   # optional: Lykoi accepts gzip, and JSON shrinks about tenfold
```

| In the report | In Lykoi |
| --- | --- |
| The image | A `container_image` entity, identified by its registry digest (`RepoDigests`), or by its image ID for a local build, and named by its tag |
| Each vulnerability | An OCSF Detection Finding with the CVE and CVSS, advisory aliases (GHSA and others), the package, installed and fixed versions, and the fix as remediation |

- **Problems:** a CVE is one problem across images and tools. A vulnerability without a CVE yet (a GHSA, a Debian `TEMP-` ID) is grouped by that advisory ID ([ADR 0009](../../docs/adr/0009-finding-problems.md)).
- **What a report resolves:** a report is the whole state of its image. When the next report of the same image no longer lists a vulnerability, its finding is resolved; other images are left alone.
- **Limits:** only `trivy image` reports (`ArtifactType: container_image`). Filesystem, repository and Kubernetes reports are refused with a clear error, for now. Misconfiguration and secret results in the same report are ignored.

Untrusted input: the report is parsed as JSON only and every string in it stays data.

Tested against a real report of `python:3.12-slim-trixie`, the image Lykoi is built on (`tests/fixtures/`).
