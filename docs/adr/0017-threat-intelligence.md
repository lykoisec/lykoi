# 17. Threat intelligence: feeds that mark what Lykoi already knows

Date: 2026-11-23

## Status

Accepted. Builds on [ADR 0010](0010-correlation-and-risk.md) (risk), [ADR 0015](0015-context-graph.md) (the context graph). Replaces OpenCTI as the first answer to requirement F4.

## Context

A finding matters more when the world is already exploiting it, and an address matters more when it is a known command-and-control server. Threat intelligence answers both, but it comes in two very different shapes:

- **Facts about CVEs.** CISA's Known Exploited Vulnerabilities catalogue (KEV) lists the CVEs exploited in the wild, about 1,800 of them. FIRST's EPSS gives every published CVE, about 400,000 of them, a daily probability of being exploited in the next 30 days. Both are public and need no key.
- **Indicators.** Lists of malicious addresses, domains, URLs and file hashes: abuse.ch (ThreatFox, URLhaus, MalwareBazaar, Feodo Tracker), which needs a free key since 2025, or a team's own MISP or OpenCTI. Tens of thousands of entries, almost none of which are in any one estate.

OpenCTI was the plan, but it is a platform to run (a search engine, a queue, object storage and workers, several gigabytes of memory) for a team that does not have one yet. Lykoi should bring threat intelligence with no service to run, and read OpenCTI or MISP when a team already does.

Indicators must never become entities. A feed is not part of the estate: a graph with 40,000 malicious addresses nobody talked to is noise, and it would turn Lykoi into the intelligence platform it decided not to be.

## Decision

- **A new kind of source: `IntelSource`.** An intelligence connector collects on a schedule, like a Connect source, but yields indicators and CVE facts instead of entities and findings. Each collection is the whole state of what that source lists: an indicator or a fact it no longer lists is removed.
- **Indicators live in their own table**, keyed by the identifier they would match (`ip`, `fqdn`, `url_origin`, `sha256`), with the threat they are about, a confidence, a reference and when the feed first and last listed them. A URL indicator also yields the `fqdn` of its host, which is what other sources name; the finding says the domain hosted that URL.
- **Matching only marks what exists.** After a collection, and after every ingest, the worker matches indicators against the identifiers of existing entities. A match is a finding of the intelligence source on that entity, in the `threat_intel` risk domain: *"Known malicious address: 203.0.113.45 (ThreatFox: Cobalt Strike C2)"*. It is a state: when the feed stops listing the indicator, the finding resolves. An indicator that matches nothing stays in its table and costs nothing.
- **CVE facts mark problems, not entities.** A CVE problem shows whether it is in KEV (with the date CISA added it, and whether it is known to be used in ransomware) and its EPSS score and percentile. Risk weighs them: a CVE in KEV counts as critical on every entity it affects, and an EPSS of 0.5 or more as at least high, whatever severity the scanner gave it. The risk explanation says why: *"Critical: CVE-2024-6387 (exploited in the wild, CISA KEV)"*.
- **Only what the estate needs is kept.** EPSS scores every published CVE, about 400,000 a day; Lykoi keeps the scores of the CVEs its findings name, and every KEV entry (a few thousand), so a CVE in KEV found tomorrow counts at once. A CVE that appears between two collections gets its EPSS score at the next one, within a day.
- **Feeds shipped with Lykoi:**
  - KEV and EPSS, on by default, daily, no key.
  - abuse.ch ThreatFox and URLhaus, when the source is given an abuse.ch Auth-Key (stored encrypted, like other secrets). Without one, the source says what it does not get.
- **MISP and OpenCTI** become optional connectors of this same kind, last on the roadmap, for teams that already run them.

## Consequences

- F4 needs no new service: the worker downloads a few megabytes a day, and keeps a few thousand rows.
- A medium CVE that is being exploited now outranks a critical one nobody exploits, and the explanation shows it.
- An address that brute-forced a host and is on a C2 list becomes a finding on that address, which correlation can use (an access after brute force from a known-malicious address).
- The indicator table holds data about no one in the estate. It is bounded by the feeds' size and replaced on every collection.
- Without an abuse.ch key, Lykoi has no indicators of its own: only KEV and EPSS. The setup says so.
- Feeds can be wrong. Every intelligence finding names its feed and links to its reference, and can be suppressed like any other finding.
