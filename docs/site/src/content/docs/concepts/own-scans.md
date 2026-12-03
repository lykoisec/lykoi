---
title: Lykoi's own scans
description: Why a scan Lykoi ran never shows up as an attack in another tool.
sidebar:
  order: 6
---

When Lykoi's Nuclei runner scans your web application, Wazuh on that server sees probes from
an unknown address. Without care, Lykoi would correlate its own scan as an attack.

It does not ([ADR 0022](https://github.com/lykoisec/lykoi/blob/main/docs/adr/0022-own-scans.md)):

1. **The runner says where it scans from.** Before the first probe, it works out the local
   address it reaches each target from, without sending anything, and tells Lykoi.
2. **Each run gets a scan window**, from a minute before it started to ten minutes after it
   finished, because other tools index what they saw late.
3. **Before each correlation, Lykoi suppresses what came from a window:** an event whose actor
   is one of those addresses, inside the window, and still new. It records which run it was.

Suppressed findings are never evidence for an incident and add no risk. They stay visible,
labelled as Lykoi's own scan.

Vulnerabilities and other state findings are never suppressed this way, and neither is a
finding a person already acted on.

## Scanners behind NAT

If the targets see the scans coming from another address, list it in the Nuclei source's
`scanner_addresses` setting ([Nuclei](/sources/nuclei/#settings)).
