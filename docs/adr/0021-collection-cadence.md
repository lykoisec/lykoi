# 21. When Lykoi reads each source: live events and scan schedules

Date: 2026-11-26

## Status

Accepted. Builds on [ADR 0002](0002-initial-stack.md) (the job queue on PostgreSQL), [ADR 0003](0003-ingest-modes-and-managed-runners.md) (ingest modes) and [ADR 0010](0010-correlation-and-risk.md) (correlation).

## Context

Every source ran on one interval, 15 minutes by default, and a Wazuh collection read everything at once: agents, inventory, ports, vulnerabilities and alerts. A break-in therefore reached correlation up to 15 minutes late, although an agent sees it in seconds.

Scanners are the opposite case. Prowler reads a whole cloud account, Trivy every image and Nuclei every target. They take minutes to hours, and what they find changes slowly. People want them at a time they choose, such as every night at 03:00, and also on demand.

## Decision

### Live events between collections

- A Connect connector may declare a **live pass**: `ApiSource.live_seconds` and `collect_live(since)`. The live pass reads only events new since the last pass. It never reads state, such as inventory, vulnerabilities or checks, and it never resolves anything: the full collection still does.
- **Wazuh has one, every 30 seconds.** It reads only new alerts, in one query to the indexer, and makes no call to the manager API. Inventory and vulnerabilities stay on the source's schedule. A break-in reaches correlation within a minute.
- **The worker queues it as a `live` job.** A source gets one only once its first collection has worked, because that collection reads the lookback. It never gets one while a collection of that source is waiting or running, because both read the same alerts.
- **Each pass reads from the start of the last pass that worked, minus the usual five-minute overlap.** Ingest is idempotent, so the overlap costs nothing.
- **A pass leaves no run behind**, because one every 30 seconds would bury the real runs. A pass that works only moves the source's cursor. A pass that fails writes why on the source (`live_error`), until a pass works again, and the next pass waits five minutes instead of 30 seconds. A source whose last full collection failed gets no live pass: the tool is not answering. The API shows this as `live` on the source, and the portal next to the schedule.
- **Correlation runs after a pass that read anything.**
- **Polling, not push.** Wazuh could push each alert through an integration script in the manager. That would need a new authenticated endpoint, and a script installed by hand in every Wazuh that was not bundled. Polling the indexer works with any Wazuh, with the read-only user Lykoi already has. A pass is a single small query, so the 30-second delay is the whole cost.

### Scan schedules

- A source runs either **every N hours**, or **daily or weekly at a time of day**, in a time zone the person picks. There is no cron syntax to learn.
- **Each connector suggests a default**: Prowler, Trivy and Nuclei daily, threat intelligence feeds every 6 hours, Connect sources every 15 minutes.
- **"Run now" stays.** On a schedule, a run counts as the scheduled one only when it starts at its time.

## Consequences

- One worker runs one job at a time. A long import, such as a large Prowler report, delays the next live pass until it ends. More workers remove the delay.
- A source with a live pass adds a short query to its tool every 30 seconds. On the bundled Wazuh this is one indexer search.
