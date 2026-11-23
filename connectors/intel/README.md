# Threat intelligence feeds

Lykoi's own threat intelligence, with no service to run ([ADR 0017](../../docs/adr/0017-threat-intelligence.md)). A Connect source that collects daily:

| Feed | What it says | What Lykoi does with it |
| --- | --- | --- |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | The CVEs exploited in the wild, when CISA added them, and whether ransomware uses them | A CVE in KEV counts as critical in risk wherever it is found, and its problem says *Exploited in the wild (CISA KEV)* |
| [FIRST EPSS](https://www.first.org/epss/) | Each CVE's probability of being exploited in the next 30 days | An EPSS of 0.5 or more counts as at least high; the problem shows the score |

Both are public and need no key. Each collection replaces the source's facts, so a CVE CISA removes from KEV stops counting. EPSS scores about 400,000 CVEs (a 3 MB download); Lykoi keeps only the scores of CVEs its findings name, so a CVE a scanner finds tomorrow gets its score at the next daily collection. Every KEV entry is kept: a few thousand rows, and a CVE in KEV counts as soon as it is found.

This source has no indicators of its own (malicious addresses, domains, hashes): those come with abuse.ch, which needs a free key, and with MISP or OpenCTI connectors for teams that run them. Every intelligence source shares the same matching: indicators only ever mark entities other sources reported.

## Settings

| Setting | Default | Notes |
| --- | --- | --- |
| `kev` | `true` | Read CISA KEV |
| `epss` | `true` | Read FIRST EPSS |
| `kev_url`, `epss_url` | the official feeds | For a mirror, in a network without direct internet access |

## Fixtures

`tests/fixtures/kev.json` and `tests/fixtures/epss.csv` are the real feeds of 23 November 2026, trimmed: six KEV entries, three of them CVEs in other connectors' fixtures, and the EPSS rows of the CVEs in those fixtures, with the feed's own header. KEV is a work of the US government, in the public domain; EPSS is published by FIRST, free to use with attribution.
