# Changelog

What changes in each release of Lykoi, for the people who run it. The newest release comes first. The documentation site shows this file as its Releases page.

## Unreleased

### Documentation

- Contributions no longer need a Contributor Licence Agreement. They are made under the project's licence, AGPL-3.0-or-later, which the pull request template asks contributors to confirm.

## 0.1.1 (2026-12-22)

### Changed

- The API, the worker and the Trivy and Nuclei runners run on Python 3.14 (was 3.12). The Prowler runner keeps the Python of Prowler's own image. Installing the packages yourself still works on Python 3.12 or newer.
- The Trivy runner runs Trivy 0.77.0 (was 0.76.2). Its reports read the same.
- The Prowler runner runs Prowler 5.54.0 (was 5.51.0). The recorded test data still comes from 5.51.0.
- The API and the worker run FastAPI 0.166.0, uvicorn 0.56.0, pydantic-settings 2.16.4 and cryptography 51.0.1.
- The images are built with uv 0.13.17.
- The portal's dependencies are updated, among them React Router 8.5.4.
- The Wazuh stack that Lykoi can start for you uses the current images of Wazuh 4.14.11.

### Documentation

- The Wazuh source says which versions it reads: 4.8 to 4.14. Wazuh 5, released on 15 December 2026, is not supported yet ([#80](https://github.com/lykoisec/lykoi/issues/80)).
- Running a release needs no GitHub login: the images on ghcr.io are public.
- The README shows the 83-second tour.

## 0.1.0 (2026-12-09)

The first release of Lykoi: an open source, self-hosted context layer that joins what your security tools see and tells you what to deal with first.

### Added

- **Sources:** Wazuh (connect yours, or start one already wired to Lykoi), Prowler for AWS and Kubernetes, Trivy and Nuclei, each read, imported or run by Lykoi on a schedule. CISA KEV, EPSS and abuse.ch ThreatFox and URLhaus add threat intelligence with no service to run.
- **One graph:** hosts, IPs, users, images, cloud resources, domains and services resolved across sources. Strong identifiers merge entities; weak ones only suggest a merge for a person to decide.
- **Incidents across sources:** eight correlation rules, three of them over the graph, each with its evidence and next steps. Risk scores say where their points come from.
- **One API:** the portal, scripts and a read-only MCP server for AI agents use the same scoped tokens and audit log. Text from logs is untrusted everywhere.
- **Deploy:** Docker Compose, demo data with `./deploy/demo.sh`, no telemetry.
- **Images:** `lykoi-api` and the Trivy, Prowler and Nuclei runners on `ghcr.io/lykoisec`, for amd64 and arm64, signed with Sigstore, with an SBOM and build provenance.
