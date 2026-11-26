# SPDX-License-Identifier: AGPL-3.0-or-later
"""Lykoi's own scans, told apart from attacks (ADR 0022).

A Nuclei scan logs in to SSH and sends attack payloads on purpose, and Wazuh rightly
reports it. A runner says which addresses it probes from when a run starts; an event
another source reports from one of them while the run lasts is the scan. It stays a
finding, suppressed and marked with the run, so it opens no incident and adds no risk.
"""

from datetime import datetime, timedelta

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

# Before the first probe, the runner has already said where it scans from; after the
# run, other tools may still be indexing what they saw.
BEFORE = timedelta(minutes=1)
AFTER = timedelta(minutes=10)

_MARK = text(
    """
    UPDATE findings AS f
    SET status = 'suppressed', own_scan_job_id = w.job_id
    FROM finding_entities AS fe
    JOIN entity_identifiers AS ei ON ei.entity_id = fe.entity_id
    JOIN scan_windows AS w
      ON w.address = CASE WHEN ei.scheme = 'scoped_ip' THEN split_part(ei.value, '|', 2)
                          ELSE ei.value END
    JOIN jobs AS j ON j.id = w.job_id
    WHERE fe.finding_id = f.id
      AND fe.finding_time = f.time
      AND fe.role = 'actor'
      AND ei.scheme IN ('ip', 'scoped_ip')
      AND f.time >= :since
      AND f.state = false
      AND f.status = 'new'
      AND f.own_scan_job_id IS NULL
      AND f.time >= w.started_at - :before
      AND f.time <= coalesce(j.finished_at, now()) + :after
    """
)


async def mark(session: AsyncSession, since: datetime) -> int:
    """Suppress the events since ``since`` that came from a scan of Lykoi's own.
    Returns how many. Only new events: a person's decision on a finding stands."""
    result = await session.execute(_MARK, {"since": since, "before": BEFORE, "after": AFTER})
    await session.commit()
    return int(getattr(result, "rowcount", 0) or 0)
