<p align="center">
  <img src="assets/brand/lykoi-banner-1500x500.png" alt="lykoi" width="750">
</p>

Lykoi is an open source, self-hosted context layer for security teams. It connects the open source security tools you already run, links what each one knows, and tells you what to deal with first.

> **Status: early development, not usable yet.** There is a project skeleton and no working features. Follow the repository if you want to see it grow, and read the [roadmap](docs/ROADMAP.md) for what comes next.

## The problem

Open source security tools are good at their own domain. Wazuh watches endpoints, Prowler checks cloud posture, Trivy and Nuclei find vulnerabilities, OpenCTI holds threat intelligence. Each one has its own console, its own data model and its own idea of what a host is.

Nothing open and self-hosted connects them. Answering "is the server with this critical vulnerability also the one raising alerts, and is it exposed in the cloud?" means opening several consoles and correlating by hand. Commercial platforms do this across domains, at prices most small teams and managed security providers cannot pay.

## What Lykoi will do

- Read from the tools you already run. They are sources, never something Lykoi replaces.
- Normalise their alerts, findings, vulnerabilities and intelligence to [OCSF](https://ocsf.io).
- Keep one inventory of hosts, IPs, users, cloud resources and services, resolved across sources.
- Group signals from different domains into incidents, with a risk score that explains itself.
- Expose everything through one REST API. The web portal, the `lykoi` CLI and a read-only MCP server for AI agents are all clients of that API, with the same authentication, permissions and audit log.

Lykoi is not a SIEM, an EDR or a managed service. Your data stays in your environment, and there is no telemetry.

## Planned sources

First release:

- [Wazuh](https://wazuh.com): alerts, agents, vulnerabilities and configuration assessment
- [Prowler](https://prowler.com): cloud findings
- [Trivy](https://trivy.dev) or [Nuclei](https://github.com/projectdiscovery/nuclei): vulnerabilities
- [OpenCTI](https://filigran.io/solutions/open-cti/): enrichment of IPs, domains and hashes

Later: Velociraptor, Zeek and Suricata, Falco, and BloodHound.

Each source is a small, independent connector. If the tool you use is missing, open a [new connector issue](https://github.com/lykoisec/lykoi/issues/new/choose).

## Documentation

- [Architecture](docs/ARCHITECTURE.md): layers, components and design rules
- [Roadmap](docs/ROADMAP.md): phases and requirements
- [What will always be open source](docs/OPEN-CORE.md)
- [Architecture decision records](docs/adr/)

## Contributing

Contributions are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) to set up the environment and learn the conventions. External contributions need a signed [Contributor Licence Agreement](docs/CLA.md), which takes one comment on your first pull request.

Everyone taking part follows the [Code of Conduct](CODE_OF_CONDUCT.md). To report a vulnerability, follow [SECURITY.md](SECURITY.md). Do not open a public issue.

## Licence

Lykoi is licensed under the [GNU Affero General Public License v3.0 or later](LICENSE). [OPEN-CORE.md](docs/OPEN-CORE.md) lists what will always stay free.
