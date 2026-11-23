# 16. Nuclei: scanning what is exposed, safely

Date: 2026-11-23

## Status

Accepted. Builds on [ADR 0003](0003-ingest-modes-and-managed-runners.md) (ingest modes), [ADR 0013](0013-managed-runners-in-practice.md) (runners) and [ADR 0015](0015-context-graph.md) (the context graph).

## Context

Prowler says how a cloud is configured, Trivy what is inside an image, Wazuh what happens on a machine. None of them looks at what is exposed from outside: a web application's admin panel, a service on a known-vulnerable version, a backup file left on a server. Nuclei does, with community templates (a request and what to match in the answer), and it reports the URL, host, address and port of each match. That gives the graph its web layer: domains, web applications and the services behind them, linked to the hosts and cloud resources other sources see.

Nuclei is an active scanner. A run sends thousands of requests to its targets, and some templates are intrusive by design: they fuzz parameters, try denial of service or write data. By default it also calls out to ProjectDiscovery's public interaction servers (interactsh) to detect blind vulnerabilities, which sends data about the target out of the network. And it downloads its templates from GitHub on first run, so two runs a week apart run different checks.

## Decision

- **Modes:** Import of `nuclei -jsonl` output files, and Managed: Lykoi's Nuclei runner scans the targets a source lists, one job per target.
- **Only what the operator lists is scanned.** Targets are URLs or host names typed into the source's settings. Nothing is discovered and scanned on its own. Scanning something you are not allowed to scan is the operator's responsibility; the docs say so.
- **Safe by default.** Managed runs exclude the `dos`, `fuzz` and `intrusive` template tags, cap the request rate, and never use interactsh (`-no-interactsh`): nothing about the target leaves the network except the requests to the target itself.
- **Pinned templates.** The runner image carries one release of `nuclei-templates`, checked against its SHA-256 at build time. Updates are off; bumping the templates is a reviewed change, like bumping Nuclei.
- **The graph (ADR 0015).** An HTTP match names a `web_app` by its origin; it is `served_by` a `service` at the address and port Nuclei reached, which `has_ip` that address; the host name, when it is not an address, is a `domain` that `resolves_to` the address. A network or TLS match names the `service`; a DNS match the `domain`. Private addresses live in the source's network (`network_scope`, default `nuclei`).
- **Findings.** A match with a CVE is a vulnerability whose problem is the CVE, shared with Trivy and Wazuh (ADR 0009). Other matches are detections whose problem is the template (`nuclei:rule:<template-id>`). Informational matches (`info` severity, mostly technology detection) are not findings: they only name what was scanned.
- **Resolution.** A file is the whole state of the targets it names (ADR 0011): a later scan that still names a web application or service resolves its findings the scan no longer reports. A target with nothing left to report, not even technology detection, is not named, so its findings stay open until retention or a person closes them.
- **What is kept.** Template ID, name, severity, description, remediation, references, classification (CVE, CWE, CVSS), the matched URL, host, address and port. Never requests, responses, extracted results (they can be the very secrets an exposure template found), or the curl command.

## Consequences

- The graph gets a web layer that meets the cloud and the machines: `shop.example.com` resolves to an address, which a load balancer or an EC2 instance from Prowler, or a Wazuh agent, also has.
- A CVE found from outside by Nuclei and from inside by Trivy or Wazuh is one problem.
- Some vulnerabilities interactsh would find are not found. An operator who wants them can run Nuclei themselves and import the file.
- Templates age until someone bumps them. The runner's README says which release it carries.
