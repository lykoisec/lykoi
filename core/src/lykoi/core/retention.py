# SPDX-License-Identifier: AGPL-3.0-or-later
"""Retention: how long Lykoi keeps what no longer matters (ARCHITECTURE: data).

The worker runs this once a day. What it keeps grows with the estate, not with the
time Lykoi has been running:

| What | Kept for, by default | Setting |
| --- | --- | --- |
| Alerts and other events | 30 days after they last happened | ``..._EVENTS_DAYS`` |
| State findings no scan saw again | 30 days after a scan last saw them | ``..._UNCHECKED_DAYS`` |
| Findings of a deleted source | at once (``forget_source``) | |
| Resolved findings | 90 days after they resolved | ``LYKOI_RETENTION_RESOLVED_DAYS`` |
| Runs (jobs) and import records | 30 days after they finished | ``LYKOI_RETENTION_RUNS_DAYS`` |
| Audit log | 365 days | ``LYKOI_RETENTION_AUDIT_DAYS`` |
| Entities and relationships no longer reported | 180 days after last seen | ``..._ENTITIES_DAYS`` |

Open findings go too: an alert from months ago, or a vulnerability no scan has checked
since, should not keep adding risk. To keep them, scan again. Risk is recomputed after.

Never removed, whatever their age: a finding that is evidence of an incident still
open; an entity with open findings, in an open incident, or with a merge in its
history (a merge can be undone, so both sides stay).
"""

import logging
import os
import uuid
from dataclasses import asdict, dataclass
from datetime import UTC, datetime, timedelta

from sqlalchemy import ColumnElement, delete, exists, func, or_
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import aliased

from lykoi.core import risk
from lykoi.core.db.models import (
    AuditEntry,
    Entity,
    EntityMerge,
    Finding,
    FindingEntity,
    Import,
    Incident,
    IncidentEntity,
    IncidentFinding,
    Job,
    Relationship,
    Source,
)

log = logging.getLogger("lykoi.retention")

OPEN_FINDING = ("new", "in_progress")
OPEN_INCIDENT = ("open", "acknowledged")


@dataclass(frozen=True)
class Policy:
    resolved_days: int = 90
    events_days: int = 30
    unchecked_days: int = 30
    runs_days: int = 30
    audit_days: int = 365
    entities_days: int = 180

    @classmethod
    def from_env(cls) -> "Policy":
        def days(name: str, default: int) -> int:
            value = int(os.environ.get(name, str(default)))
            if value < 1:
                raise ValueError(f"{name} is a number of days, 1 or more.")
            return value

        return cls(
            resolved_days=days("LYKOI_RETENTION_RESOLVED_DAYS", cls.resolved_days),
            events_days=days("LYKOI_RETENTION_EVENTS_DAYS", cls.events_days),
            unchecked_days=days("LYKOI_RETENTION_UNCHECKED_DAYS", cls.unchecked_days),
            runs_days=days("LYKOI_RETENTION_RUNS_DAYS", cls.runs_days),
            audit_days=days("LYKOI_RETENTION_AUDIT_DAYS", cls.audit_days),
            entities_days=days("LYKOI_RETENTION_ENTITIES_DAYS", cls.entities_days),
        )


@dataclass
class Removed:
    findings: int = 0
    events: int = 0
    unchecked: int = 0
    orphaned: int = 0
    jobs: int = 0
    imports: int = 0
    audit: int = 0
    relationships: int = 0
    entities: int = 0

    def summary(self) -> str:
        return ", ".join(f"{n} {what}" for what, n in asdict(self).items() if n) or "nothing"


def _count(result: object) -> int:
    return int(getattr(result, "rowcount", 0) or 0)


def _evidence() -> ColumnElement[bool]:
    """The finding is evidence of an incident still open: it stays, whatever its age."""
    return exists().where(
        IncidentFinding.finding_id == Finding.id,
        IncidentFinding.finding_time == Finding.time,
        Incident.id == IncidentFinding.incident_id,
        Incident.status.in_(OPEN_INCIDENT),
    )


async def forget_source(session: AsyncSession, source_id: uuid.UUID) -> int:
    """Remove a source's findings, before the source itself is deleted. Evidence of an
    open incident stays until the incident ends. Recomputes risk; does not commit."""
    removed = _count(
        await session.execute(delete(Finding).where(Finding.source_id == source_id, ~_evidence()))
    )
    if removed:
        await risk.recompute(session)
    return removed


async def apply(session: AsyncSession, policy: Policy, now: datetime | None = None) -> Removed:
    """Remove what the policy no longer keeps. Commits."""
    now = now or datetime.now(UTC)
    removed = Removed()

    evidence = _evidence()
    # The demo is never scanned again; it stays whole until someone removes it.
    demo = exists().where(Source.id == Finding.source_id, Source.demo.is_(True))
    # Alerts are never resolved by absence (ADR 0010): they go once they stop happening.
    removed.events = _count(
        await session.execute(
            delete(Finding).where(
                Finding.state.is_(False),
                Finding.last_seen < now - timedelta(days=policy.events_days),
                ~evidence,
                ~demo,
            )
        )
    )
    # A vulnerability or failed check is only as true as the last scan that saw it.
    removed.unchecked = _count(
        await session.execute(
            delete(Finding).where(
                Finding.state.is_(True),
                Finding.status != "resolved",
                func.coalesce(Finding.last_collected_at, Finding.last_seen)
                < now - timedelta(days=policy.unchecked_days),
                ~evidence,
                ~demo,
            )
        )
    )
    # Evidence of a deleted source's incident, once the incident has ended.
    removed.orphaned = _count(
        await session.execute(delete(Finding).where(Finding.source_id.is_(None), ~evidence))
    )
    removed.findings = _count(
        await session.execute(
            delete(Finding).where(
                Finding.status == "resolved",
                Finding.resolved_at < now - timedelta(days=policy.resolved_days),
                ~evidence,
            )
        )
    )

    finished = now - timedelta(days=policy.runs_days)
    removed.imports = _count(
        await session.execute(
            delete(Import).where(Import.finished_at.is_not(None), Import.finished_at < finished)
        )
    )
    removed.jobs = _count(
        await session.execute(
            delete(Job).where(
                Job.status.not_in(("queued", "running")),
                Job.finished_at.is_not(None),
                Job.finished_at < finished,
            )
        )
    )

    removed.audit = _count(
        await session.execute(
            delete(AuditEntry).where(AuditEntry.at < now - timedelta(days=policy.audit_days))
        )
    )

    gone = now - timedelta(days=policy.entities_days)
    removed.relationships = _count(
        await session.execute(delete(Relationship).where(Relationship.last_seen < gone))
    )
    child = aliased(Entity)
    kept = or_(
        exists().where(
            FindingEntity.entity_id == Entity.id,
            Finding.id == FindingEntity.finding_id,
            Finding.time == FindingEntity.finding_time,
            Finding.status.in_(OPEN_FINDING),
        ),
        exists().where(
            IncidentEntity.entity_id == Entity.id,
            Incident.id == IncidentEntity.incident_id,
            Incident.status.in_(OPEN_INCIDENT),
        ),
        exists().where(
            or_(EntityMerge.survivor_id == Entity.id, EntityMerge.merged_id == Entity.id)
        ),
        exists().where(child.merged_into == Entity.id),
    )
    removed.entities = _count(
        await session.execute(
            delete(Entity).where(Entity.last_seen < gone, Entity.merged_into.is_(None), ~kept)
        )
    )
    if removed.events or removed.unchecked or removed.orphaned:
        await risk.recompute(session)  # open findings left: their points go with them
    await session.commit()
    log.info("retention removed %s", removed.summary())
    return removed
