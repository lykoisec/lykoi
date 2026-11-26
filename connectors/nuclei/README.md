# Nuclei connector

Reads Nuclei 3 results (tested with 3.11.1 and nuclei-templates 10.5.2), in two modes ([ADR 0016](../../docs/adr/0016-nuclei-scans.md)):

- **Import:** upload `nuclei -jsonl` output from the portal, a CI job or the CLI ([ADR 0011](../../docs/adr/0011-import-file-storage.md)).
- **Managed:** Lykoi's Nuclei runner scans the targets the source lists, one job per target ([ADR 0013](../../docs/adr/0013-managed-runners-in-practice.md)). Only those targets are scanned. Scan only what you are allowed to scan.

```sh
nuclei -u https://shop.example.com -jsonl -o results.jsonl -omit-raw -no-interactsh \
  -exclude-tags dos,fuzz,intrusive
```

## Safe by default

Managed runs exclude the `dos`, `fuzz` and `intrusive` template tags, cap the rate at 50 requests a second, and never use interactsh (`-no-interactsh`), so nothing about the target is sent to ProjectDiscovery's public servers. The runner image carries nuclei-templates 10.5.2, checked against its SHA-256 at build time; updates are off, and bumping them is a reviewed change.

Targets resolve with the runner's own DNS (`-system-resolvers`), so names only internal DNS or Docker know work. Nuclei drops a target for good once a name lookup or connection to it fails, and still exits 0: the runner then fails the run and says why, rather than report a clean scan that would resolve findings it never checked. Docker's embedded DNS can drop lookups under a full scan's load; in a Docker lab, target the address instead.

## What it brings

| In the results | In Lykoi |
| --- | --- |
| An HTTP match | A `web_app` named by its origin (`https://shop.example.com:443`), `served_by` the `service` at the address and port Nuclei reached |
| The address Nuclei reached | An `ip` the service `has_ip`. Private addresses live in the source's network: `network_scope`, default `nuclei` |
| A host name | A `domain` that `resolves_to` that address |
| A network or TLS match | The `service`; a DNS match, the `domain` |
| A match of severity low or higher | A finding on the web application, service or domain. With a CVE, the problem is the CVE, shared with Trivy and Wazuh; otherwise the template (`nuclei:rule:<template-id>`) |
| An `info` match (technology detection) | No finding: it only names what was scanned |

A file is the whole state of the targets it names: a later scan that still names a web application resolves the findings it no longer reports. A target with nothing left to report, not even technology detection, is not named, so its findings stay open until retention or a person closes them.

**Never kept:** requests, responses, extracted results (they can be the secrets an exposure template found) and the curl command.

Untrusted input: each line is read as JSON only, and every string in it stays data.

## Settings

| Setting | Default | Notes |
| --- | --- | --- |
| `targets` | `[]` | URLs or host names, with an optional port. Managed mode only |
| `network_scope` | `nuclei` | The network the private addresses Nuclei reaches live in, if another source sees it, for example `aws:subnet-0abc` |
| `scanner_addresses` | none | Only behind NAT: the addresses the targets see the scans come from. The runner reports its own address by itself; what other sources see from these addresses during a scan is suppressed as Lykoi's own scan ([ADR 0022](../../docs/adr/0022-own-scans.md)) |

## Fixtures

`tests/fixtures/juice-shop.jsonl` is a real `nuclei` 3.11.1 run with nuclei-templates 10.5.2 against [OWASP Juice Shop](https://github.com/juice-shop/juice-shop) v20.4.0, an application that is insecure on purpose, on an isolated local Docker network where it answers as `shop.lykoi.test`. Run with `-omit-raw -exclude-tags dos,fuzz,intrusive -no-interactsh`; the `curl-command` and any `extracted-results` are removed.
