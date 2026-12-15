<p align="center">
  <img src="assets/brand/lykoi-banner-1500x500.png" alt="lykoi" width="750">
</p>

Lykoi is an open source, self-hosted context layer for security teams. It connects the open source security tools you already run, links what each one knows, and tells you what to deal with first.

> **Status: v0.1.0, the first release.** Lykoi reads, imports or runs Wazuh, Prowler, Trivy and Nuclei, adds CISA KEV, EPSS and abuse.ch, and correlates them into incidents through its API, portal and MCP server. Run it next to your tools, with read-only access, and tell us what breaks. The [roadmap](docs/ROADMAP.md) says what comes next.

https://github.com/user-attachments/assets/5d7a18cb-c192-4b12-be1b-e61870aaef99

The 83-second tour, also on [YouTube](https://www.youtube.com/watch?v=0RMkDIIhtoc).

## Try it

With Docker, git and openssl:

```sh
git clone https://github.com/lykoisec/lykoi.git && cd lykoi
./deploy/demo.sh
```

It starts Lykoi with an invented company seen by several tools at once, and prints the address of the portal and a token to sign in. [deploy/README.md](deploy/README.md) says what the demo holds, and how to run Lykoi with your own tools or with a bundled Wazuh.

## The problem

Open source security tools are good at their own domain. Wazuh watches endpoints, Prowler checks cloud posture, Trivy and Nuclei find vulnerabilities, OpenCTI holds threat intelligence. Each one has its own console, its own data model and its own idea of what a host is.

Nothing open and self-hosted connects them. Answering "is the server with this critical vulnerability also the one raising alerts, and is it exposed in the cloud?" means opening several consoles and correlating by hand. Commercial platforms do this across domains, at prices most small teams and managed security providers cannot pay.

## What Lykoi does

- Reads from the tools you already run, imports their results, or runs the scanners for you. They are sources, never something Lykoi replaces.
- Normalises their alerts, findings, vulnerabilities and intelligence to [OCSF](https://ocsf.io).
- Keeps one inventory of hosts, IPs, users, cloud resources and services, resolved across sources, as a graph.
- Groups signals from different domains into incidents, with a risk score that explains itself. Wazuh alerts reach correlation within a minute.
- Exposes everything through one REST API. The web portal and a read-only MCP server for AI agents are clients of that API, with the same authentication, permissions and audit log; the `lykoi` CLI comes next.

Lykoi is not a SIEM, an EDR or a managed service. Your data stays in your environment, and there is no telemetry.

## Sources

In v0.1:

- [Wazuh](https://wazuh.com): agents, inventory, vulnerabilities, configuration assessment and alerts. Connect yours, or let Lykoi start one already wired to it.
- [Prowler](https://prowler.com): AWS and Kubernetes findings, imported or scanned by Lykoi.
- [Trivy](https://trivy.dev): vulnerabilities in images, imported or scanned by Lykoi.
- [Nuclei](https://github.com/projectdiscovery/nuclei): exposures in web applications and services, imported or scanned by Lykoi.
- Threat intelligence: [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) and [EPSS](https://www.first.org/epss/) for CVEs, and [abuse.ch](https://abuse.ch) ThreatFox and URLhaus for addresses, domains, URLs and hashes.

Next: MISP and OpenCTI, Prowler on Azure and GCP, then Velociraptor, Zeek and Suricata, Falco, and BloodHound.

Each source is a small, independent connector. If the tool you use is missing, open a [new connector issue](https://github.com/lykoisec/lykoi/issues/new/choose).

## Documentation

[docs.lykoi.app](https://docs.lykoi.app) covers installing Lykoi, each source, the portal, the API and the MCP server. In this repository:

- [Architecture](docs/ARCHITECTURE.md): layers, components and design rules
- [Roadmap](docs/ROADMAP.md): phases and requirements
- [What will always be open source](docs/OPEN-CORE.md)
- [Architecture decision records](docs/adr/)

## Contributing

Contributions are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) to set up the environment and learn the conventions. External contributions need a signed [Contributor Licence Agreement](docs/CLA.md), which takes one comment on your first pull request.

Everyone taking part follows the [Code of Conduct](CODE_OF_CONDUCT.md). To report a vulnerability, follow [SECURITY.md](SECURITY.md). Do not open a public issue.

## Licence

Lykoi is licensed under the [GNU Affero General Public License v3.0 or later](LICENSE). [OPEN-CORE.md](docs/OPEN-CORE.md) lists what will always stay free.
