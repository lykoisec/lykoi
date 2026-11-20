# SPDX-License-Identifier: AGPL-3.0-or-later
"""The job queue on PostgreSQL (ADR 0002, 0003).

Workers and runners claim jobs with ``FOR UPDATE SKIP LOCKED``, so several
can poll at once without taking the same job. A job whose lock expires (its
worker died) goes back to the queue, up to ``MAX_ATTEMPTS``.
"""

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import and_, func, or_, select, text, update
from sqlalchemy.ext.asyncio import AsyncSession

from lykoi.core.db.models import Job, Source

LOCK = timedelta(minutes=30)
MAX_ATTEMPTS = 3


async def enqueue(
    session: AsyncSession,
    source_id: uuid.UUID,
    kind: str = "collect",
    params: dict[str, Any] | None = None,
) -> Job:
    job = Job(source_id=source_id, kind=kind, params=params or {})
    session.add(job)
    await session.flush()
    await session.refresh(job)
    return job


async def has_pending(session: AsyncSession, source_id: uuid.UUID, kind: str) -> bool:
    found = await session.scalar(
        select(Job.id).where(
            Job.source_id == source_id, Job.kind == kind, Job.status.in_(("queued", "running"))
        )
    )
    return found is not None


async def claim(
    session: AsyncSession, worker: str, kinds: tuple[str, ...], source_id: uuid.UUID | None = None
) -> Job | None:
    """Take the oldest due job of these kinds (optionally for one source), or None."""
    now = datetime.now(UTC)
    candidate = (
        select(Job.id)
        .where(Job.status == "queued", Job.run_after <= now, Job.kind.in_(kinds))
        .order_by(Job.run_after)
        .limit(1)
        .with_for_update(skip_locked=True)
    )
    if source_id is not None:
        candidate = candidate.where(Job.source_id == source_id)
    job = await session.scalar(
        update(Job)
        .where(Job.id == candidate.scalar_subquery())
        .values(
            status="running",
            locked_by=worker,
            locked_until=now + LOCK,
            started_at=now,
            attempts=Job.attempts + 1,
        )
        .returning(Job)
    )
    await session.commit()
    return job


async def finish(
    session: AsyncSession,
    job_id: uuid.UUID,
    *,
    error: str | None = None,
    result: dict[str, Any] | None = None,
) -> None:
    await session.execute(
        update(Job)
        .where(Job.id == job_id)
        .values(
            status="failed" if error else "succeeded",
            error=error[:4000] if error else None,
            result=result,
            finished_at=func.now(),
            locked_by=None,
            locked_until=None,
        )
    )
    await session.commit()


async def recover_stale(session: AsyncSession) -> None:
    """Requeue jobs whose worker vanished; fail them after MAX_ATTEMPTS."""
    now = datetime.now(UTC)
    stale = and_(Job.status == "running", Job.locked_until < now)
    await session.execute(
        update(Job)
        .where(stale, Job.attempts < MAX_ATTEMPTS)
        .values(status="queued", locked_by=None, locked_until=None)
    )
    await session.execute(
        update(Job)
        .where(stale, Job.attempts >= MAX_ATTEMPTS)
        .values(status="failed", error="The worker stopped before finishing.", finished_at=now)
    )
    await session.commit()


async def schedule_due(session: AsyncSession) -> int:
    """Queue a collect job for each enabled Connect source that is due. Returns how many."""
    now = datetime.now(UTC)
    due = await session.scalars(
        select(Source).where(
            Source.enabled.is_(True),
            Source.mode == "connect",
            or_(
                Source.last_run_at.is_(None),
                Source.last_run_at + Source.schedule_minutes * text("interval '1 minute'") <= now,
            ),
        )
    )
    queued = 0
    for source in due.all():
        if not await has_pending(session, source.id, "collect"):
            await enqueue(session, source.id, "collect")
            queued += 1
    await session.commit()
    return queued
