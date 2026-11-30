# SPDX-License-Identifier: AGPL-3.0-or-later
"""The job queue on PostgreSQL (ADR 0002, 0003).

Workers and runners claim jobs with ``FOR UPDATE SKIP LOCKED``, so several
can poll at once without taking the same job. A job whose lock expires (its
worker died) goes back to the queue, up to ``MAX_ATTEMPTS``.
"""

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import ColumnElement, and_, case, func, or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from lykoi.connectors.sdk import ManagedSource
from lykoi.core import connectors, schedule
from lykoi.core.db.models import Job, Source

LOCK = timedelta(minutes=30)
# A runner reports "running" every minute; a lease this long survives a few missed beats.
RUNNER_LEASE = timedelta(minutes=15)
# After a live pass failed, the next waits this long: a tool that is down is not asked
# every 30 s (ADR 0021).
LIVE_RETRY = timedelta(minutes=5)
MAX_ATTEMPTS = 3
GAVE_UP = (
    "The run stopped before finishing three times: its worker or runner went away, or the "
    "machine slept. The next run follows the schedule."
)

# A managed run whose runner pushed its file: the worker parses it under the same job.
RUN_WITH_FILE = and_(Job.kind == "run", Job.params.has_key("import_id"))
FOR_WORKER = or_(Job.kind.in_(("collect", "live", "import")), RUN_WITH_FILE)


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
    session: AsyncSession,
    worker: str,
    which: ColumnElement[bool],
    *,
    source_id: uuid.UUID | None = None,
    lock: timedelta = LOCK,
) -> Job | None:
    """Take the oldest due job matching ``which`` (optionally for one source), or None.

    A managed run that comes back to the worker with its file keeps its start
    time and attempt count: parsing it is the same run.
    """
    now = datetime.now(UTC)
    candidate = (
        select(Job.id)
        .where(Job.status == "queued", Job.run_after <= now, which)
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
            locked_until=now + lock,
            started_at=case((RUN_WITH_FILE, func.coalesce(Job.started_at, now)), else_=now),
            attempts=case((RUN_WITH_FILE, Job.attempts), else_=Job.attempts + 1),
        )
        .returning(Job)
    )
    await session.commit()
    return job


def for_runner(connector: str) -> ColumnElement[bool]:
    """Runs a runner of ``connector`` may claim: not yet run, for its enabled sources."""
    sources = select(Source.id).where(
        Source.connector == connector, Source.mode == "managed", Source.enabled.is_(True)
    )
    return and_(Job.kind == "run", ~Job.params.has_key("import_id"), Job.source_id.in_(sources))


async def queue_runs(session: AsyncSession, source: Source) -> list[Job]:
    """Queue one run per target of a managed source (ADR 0013). The caller commits."""
    cls = connectors.get(source.connector)
    if cls is None or not issubclass(cls, ManagedSource):
        return []
    return [
        await enqueue(session, source.id, "run", job.model_dump(mode="json"))
        for job in cls.job_params(source.config)
    ]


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
    given_up = await session.execute(
        update(Job)
        .where(stale, Job.attempts >= MAX_ATTEMPTS)
        .values(status="failed", error=GAVE_UP, finished_at=now)
        .returning(Job.source_id, Job.kind)
    )
    # The source says so, and counts it as its run: otherwise it stays due, and the
    # scheduler queues the same work again at once, all day long.
    sources = {source for source, kind in given_up.all() if kind in ("collect", "run")}
    if sources:
        await session.execute(
            update(Source)
            .where(Source.id.in_(sources))
            .values(status="error", status_detail=GAVE_UP, last_run_at=now)
        )
    await session.commit()


async def schedule_due(session: AsyncSession) -> int:
    """Queue the work of every enabled source that is due (ADR 0021): a collection for
    a Connect source, one run per target for a managed one, plus live passes. Returns
    how many jobs."""
    now = datetime.now(UTC)
    sources = await session.scalars(
        select(Source).where(
            Source.enabled.is_(True),
            Source.demo.is_(False),
            Source.mode.in_(("connect", "managed")),
        )
    )
    queued = await _schedule_live(session, now)
    for source in sources.all():
        when = schedule.due(
            schedule.parse(source.schedule),
            now=now,
            last_run_at=source.last_run_at,
            last_scheduled_at=source.last_scheduled_at,
            created_at=source.created_at,
        )
        if when is None:
            continue
        kind = "collect" if source.mode == "connect" else "run"
        if await has_pending(session, source.id, kind):
            continue
        source.last_scheduled_at = when
        if kind == "collect":
            await enqueue(session, source.id, "collect")
            queued += 1
        else:
            queued += len(await queue_runs(session, source))
    await session.commit()
    return queued


async def _schedule_live(session: AsyncSession, now: datetime) -> int:
    """Queue a live pass (ADR 0021) for every enabled Connect source whose connector has
    one and is due, unless a collection or a live pass of it is already waiting or
    running: a collection reads the same events, and two at once would race."""
    queued = 0
    sources = await session.scalars(
        select(Source).where(
            Source.enabled.is_(True), Source.demo.is_(False), Source.mode == "connect"
        )
    )
    for source in sources.all():
        cls = connectors.get(source.connector)
        every = getattr(cls, "live_seconds", None) if cls is not None else None
        if not every:
            continue
        if source.last_success_at is None or source.status == "error":
            continue  # live passes follow a collection that works; it reads the lookback
        if source.live_error:
            every = max(every, int(LIVE_RETRY.total_seconds()))  # the tool is not answering
        if source.live_at is not None and source.live_at + timedelta(seconds=every) > now:
            continue
        if await has_pending(session, source.id, "live") or await has_pending(
            session, source.id, "collect"
        ):
            continue
        await enqueue(session, source.id, "live")
        queued += 1
    return queued
