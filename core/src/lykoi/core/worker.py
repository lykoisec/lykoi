# SPDX-License-Identifier: AGPL-3.0-or-later
"""The Lykoi worker: schedules and runs collections from Connect sources.

    python -m lykoi.core.worker

Settings: LYKOI_DATABASE_URL, LYKOI_SECRET_KEY, and optionally
LYKOI_WORKER_POLL_SECONDS (default 5).
"""

import asyncio
import contextlib
import logging
import os
import signal
import socket
import uuid
from datetime import UTC, datetime, timedelta

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from lykoi.connectors.sdk import ApiSource
from lykoi.core import jobs
from lykoi.core.correlation import correlate
from lykoi.core.db import normalise_url
from lykoi.core.db.models import Job, Source
from lykoi.core.ingest import ingest
from lykoi.core.resolution import resolve_missing
from lykoi.core.sources import SourceError, build, record_run

log = logging.getLogger("lykoi.worker")

# Read a little before the last success, so records indexed late are not missed.
OVERLAP = timedelta(minutes=5)


CORRELATION_LOOKBACK = timedelta(hours=48)


async def run_collect(factory: async_sessionmaker[AsyncSession], job: Job) -> None:
    started = job.started_at or datetime.now(UTC)
    async with factory() as session:
        source = await session.get(Source, job.source_id)
        if source is None:
            await jobs.finish(session, job.id, error="The source no longer exists.")
            return
        source_id = source.id  # attributes expire on rollback; keep what the error path needs
        try:
            connector = build(source)
            if not isinstance(connector, ApiSource):
                raise SourceError(f"The {source.connector} connector cannot collect from an API.")
            since = source.last_success_at - OVERLAP if source.last_success_at else None
            stats = await ingest(
                session, source.id, connector, connector.collect(since=since), collected_at=started
            )
            if connector.full_state:
                stats.resolved = await resolve_missing(
                    session, source_id, collected_since=started, job_id=job.id
                )
        except Exception as error:
            await session.rollback()
            detail = str(error) if isinstance(error, SourceError) else f"Collection failed: {error}"
            log.warning("collect for source %s failed: %s", source_id, detail)
            await record_run(session, source_id, started=started, ok=False, detail=detail)
            await jobs.finish(session, job.id, error=detail)
            return
        # Correlate what arrived, looking back far enough to catch slow sequences.
        try:
            correlation = await correlate(session, since=started - CORRELATION_LOOKBACK)
            log.info("correlated after source %s: %s", source_id, correlation.summary())
        except Exception:
            await session.rollback()
            log.exception("correlation after source %s failed", source_id)
        await record_run(session, source_id, started=started, ok=True, detail=stats.summary())
        await jobs.finish(session, job.id, result=stats.as_dict())
        log.info("collected source %s: %s", source_id, stats.summary())


async def run_once(factory: async_sessionmaker[AsyncSession], worker_id: str) -> bool:
    """Schedule due work and run one job. Returns whether a job ran."""
    async with factory() as session:
        await jobs.recover_stale(session)
        await jobs.schedule_due(session)
        job = await jobs.claim(session, worker_id, ("collect",))
    if job is None:
        return False
    await run_collect(factory, job)
    return True


async def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    logging.getLogger("httpx").setLevel(logging.WARNING)  # one line per request is too much
    url = os.environ.get("LYKOI_DATABASE_URL")
    if not url:
        raise SystemExit("Set LYKOI_DATABASE_URL to the PostgreSQL URL.")
    poll = float(os.environ.get("LYKOI_WORKER_POLL_SECONDS", "5"))
    worker_id = f"{socket.gethostname()}-{uuid.uuid4().hex[:6]}"
    engine = create_async_engine(normalise_url(url), pool_pre_ping=True)
    factory = async_sessionmaker(engine, expire_on_commit=False)

    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, stop.set)

    log.info("worker %s started", worker_id)
    while not stop.is_set():
        try:
            ran = await run_once(factory, worker_id)
        except Exception:
            log.exception("worker loop error")
            ran = False
        if not ran:
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(stop.wait(), timeout=poll)
    await engine.dispose()
    log.info("worker %s stopped", worker_id)


if __name__ == "__main__":
    asyncio.run(main())
