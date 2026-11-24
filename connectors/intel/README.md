# Threat intelligence feeds

Lykoi's own threat intelligence, with no service to run ([ADR 0017](../../docs/adr/0017-threat-intelligence.md)). A Connect source that collects daily:

| Feed | What it says | What Lykoi does with it |
| --- | --- | --- |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | The CVEs exploited in the wild, when CISA added them, and whether ransomware uses them | A CVE in KEV counts as critical in risk wherever it is found, and its problem says *Exploited in the wild (CISA KEV)* |
| [FIRST EPSS](https://www.first.org/epss/) | Each CVE's probability of being exploited in the next 30 days | An EPSS of 0.5 or more counts as at least high; the problem shows the score |

Both are public and need no key. Each collection replaces the source's facts, so a CVE CISA removes from KEV stops counting. EPSS scores about 400,000 CVEs (a 3 MB download); Lykoi keeps only the scores of CVEs its findings name, so a CVE a scanner finds tomorrow gets its score at the next daily collection. Every KEV entry is kept: a few thousand rows, and a CVE in KEV counts as soon as it is found.

This source has no indicators of its own (malicious addresses, domains, hashes): those come with the abuse.ch source below, and later with MISP or OpenCTI connectors for teams that run them. Every intelligence source shares the same matching: indicators only ever mark entities other sources reported.

## Settings

| Setting | Default | Notes |
| --- | --- | --- |
| `kev` | `true` | Read CISA KEV |
| `epss` | `true` | Read FIRST EPSS |
| `kev_url`, `epss_url` | the official feeds | For a mirror, in a network without direct internet access |

## abuse.ch

A second connector in this package, `abusech`, reads [ThreatFox](https://threatfox.abuse.ch) and [URLhaus](https://urlhaus.abuse.ch) with the team's own Auth-Key. Each collection downloads both full exports (about 6 MB zipped each) and keeps what Lykoi can match:

| Feed | Indicator | Matches | Finding |
| --- | --- | --- | --- |
| ThreatFox | `ip:port` | the address | *Known malicious address: 203.0.113.45 (ThreatFox: Cobalt Strike C2)* |
| ThreatFox | `domain` | the domain | *Known malicious domain: …* |
| ThreatFox, URLhaus | `url` | its host, an address or a domain | *Domain hosts a known malicious URL (URLhaus: Malware download)* |
| ThreatFox | `sha256_hash` | the file | *Known malicious file: …* |

MD5 and SHA-1 hashes are skipped: nothing in Lykoi is named by them. Private addresses are skipped: they are not the same machine in another network. ThreatFox's confidence becomes the finding's severity (80 or more is high, 50 or more medium); a URLhaus URL that serves malware now counts as 80, one that did in the last 90 days as 50. Each finding links to the indicator's page on abuse.ch.

### Getting a key

1. Sign in at [auth.abuse.ch](https://auth.abuse.ch) with an account you already have (GitHub, Google, LinkedIn or X).
2. Create an Auth-Key in your profile. One key works for ThreatFox and URLhaus.
3. Add an abuse.ch source in Lykoi and paste the key as its secret. Lykoi stores it encrypted.

### Terms of use

abuse.ch data is free for authenticated users with non-commercial purposes, within usage limits. Commercial use of ThreatFox and URLhaus may need a paid subscription through Spamhaus. Read [abuse.ch's terms of use](https://abuse.ch/terms-of-use/) before you enable this source: whoever owns the key accepts them. Lykoi does not redistribute abuse.ch data; each installation downloads it with its own key, once per collection (daily by default; abuse.ch asks for no more than once every 5 minutes).

The exports take the key in their URL. Lykoi sends those requests without a logging HTTP client and never writes the URL into an error, so the key does not reach logs or the portal.

### Settings

| Setting | Default | Notes |
| --- | --- | --- |
| `threatfox` | `true` | Read ThreatFox: C2 servers, payload hosts, malware hashes |
| `urlhaus` | `true` | Read URLhaus: hosts of malware URLs |
| secret `auth_key` | required | The abuse.ch Auth-Key |

## Fixtures

`tests/fixtures/kev.json` and `tests/fixtures/epss.csv` are the real feeds of 23 November 2026, trimmed: six KEV entries, three of them CVEs in other connectors' fixtures, and the EPSS rows of the CVEs in those fixtures, with the feed's own header. KEV is a work of the US government, in the public domain; EPSS is published by FIRST, free to use with attribution.

`tests/fixtures/threatfox.csv` and `tests/fixtures/urlhaus.csv` copy the format of abuse.ch's full CSV exports of 24 November 2026 (comment header, columns, quoting), but every value in them is invented, on documentation address ranges and `example` domains: abuse.ch data is not licensed for redistribution. The tests zip them as abuse.ch does.
