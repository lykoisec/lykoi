# 22. Lykoi's own scans are not attacks

Date: 2026-11-26

## Status

Accepted. Builds on [ADR 0013](0013-managed-runners-in-practice.md) (managed runners), [ADR 0016](0016-nuclei-scans.md) (Nuclei) and [ADR 0010](0010-correlation-and-risk.md) (correlation).

## Context

A managed Nuclei scan probes its targets on purpose. Its templates try SSH logins and send attack payloads to web applications. A Wazuh agent on a target sees these probes and rightly reports a brute force and web attacks. Lykoi then opened an incident against its own runner, "Brute force on an exposed service", and added the alerts to the host's risk. On the full profile, every scan did this.

## Decision

- **The runner says where it scans from before it starts.** A connector whose tool probes hosts names them for each job (`ManagedSource.reaches`): Nuclei names its target's host and port. Before running the tool, the runner finds the local address it reaches each one from. It does this by connecting a UDP socket, which sends nothing. It reports these addresses with the first `running` status.
- **Scanners behind NAT.** A Nuclei source can list the addresses its targets see the scans come from (`scanner_addresses`). They are added to the runner's own.
- **A scan window per run and address.** The API stores each address with the run's job and start (`scan_windows`). A window lasts while its job is open, from one minute before the job started to ten minutes after it finished, because other tools index what they saw late. Windows go with their job, under the runs' retention.
- **Before each correlation, the worker suppresses what came from a window.** An event finding qualifies when:
  - its actor is an IP that matches a window's address, in any network scope;
  - its time falls within that window;
  - it is still `new`.

  The worker then sets it to `suppressed` and records the run (`own_scan_job_id`). State findings, such as vulnerabilities, are never touched. Neither is a finding a person already acted on.
- **Suppressed findings are never evidence.** Correlation ignores them, whether a person or Lykoi suppressed them. Risk already counts only `new` and `in progress` findings. They stay visible, and the portal labels them as Lykoi's own scan.

## Consequences

- A Nuclei scan no longer opens incidents or raises risk on the hosts it probes. Wazuh still records what it saw, and Lykoi keeps the findings.
- An attacker on the scanner's own address during a scan would be suppressed too. The window is bounded by the run, and the findings stay visible. Running the scanner from a dedicated address keeps this narrow.
- Matching ignores the network scope, so the same private address in another network, during a scan, would be suppressed. Scans are short and private address reuse inside one estate is rare. The alternative, to scope windows, would require the runner to know the network its address is in.
- Incidents opened before this change are not reopened or closed by it. They resolve on their own like any other.
