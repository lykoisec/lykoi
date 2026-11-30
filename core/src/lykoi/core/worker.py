# SPDX-License-Identifier: AGPL-3.0-or-later
"""The Lykoi worker: schedules and runs collections, and parses imported files.

    python -m lykoi.core.worker

Settings: LYKOI_DATABASE_URL, LYKOI_SECRET_KEY, and optionally
LYKOI_WORKER_POLL_SECONDS (default 5) and LYKOI_IMPORT_MAX_EXPANDED_BYTES
(default 1 GiB, ADR 0011).
"""

import asyncio
import contextlib
import logging
import os
import signal
import socket
import uuid
from datetime import UTC, datetime, timedelta

from sqlalchemy import delete, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from lykoi.connectors.sdk import ApiSource, CheckFailed, FileSource, IntelSource
from lykoi.core import intel, jobs, own_scans, retention
from lykoi.core.correlation import correlate
from lykoi.core.db import normalise_url
from lykoi.core.db.models import Import, Job, Source
from lykoi.core.imports import DEFAULT_MAX_EXPANDED_BYTES, PostgresStore, spool
from lykoi.core.ingest import ingest
from lykoi.core.resolution import resolve_missing
from lykoi.core.sources import SourceError, build, record_run

log = logging.getLogger("lykoi.worker")

# Read a little before the last success, so records indexed late are not missed.
OVERLAP = timedelta(minutes=5)


CORRELATION_LOOKBACK = timedelta(hours=48)
RETENTION_EVERY = timedelta(days=1)


async def _correlate(session: AsyncSession, source_id: uuid.UUID, started: datetime) -> None:
    """Correlate what arrived, looking back far enough to catch slow sequences, once
    Lykoi's own scans are told apart from attacks (ADR 0022)."""
    try:
        own = await own_scans.mark(session, since=started - CORRELATION_LOOKBACK)
        if own:
            log.info("%s findings from Lykoi's own scans suppressed", own)
        correlation = await correlate(session, since=started - CORRELATION_LOOKBACK)
        log.info("correlated after source %s: %s", source_id, correlation.summary())
    except Exception:
        await session.rollback()
        log.exception("correlation after source %s failed", source_id)


async def _mark(session: AsyncSession, started: datetime, job_id: uuid.UUID) -> None:
    """New entities may be on a feed: match intelligence again (ADR 0017). A failure here
    is logged, never the ingest's."""
    try:
        found = await intel.match(session, started=started, job_id=job_id)
        if found.matches or found.resolved:
            log.info("intelligence: %s", found.summary())
    except Exception:
        await session.rollback()
        log.exception("matching intelligence failed")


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
            if isinstance(connector, IntelSource):
                # Feeds are kept, never ingested as entities; then marked where they match.
                stored = await intel.store(
                    session, source.id, connector, connector.collect(), collected_at=started
                )
                found = await intel.match(session, started=started, job_id=job.id)
                stored.matches, stored.resolved = found.matches, found.resolved
                await _correlate(session, source_id, started)
                await record_run(
                    session, source_id, started=started, ok=True, detail=stored.summary()
                )
                await jobs.finish(session, job.id, result=stored.as_dict())
                log.info("collected intelligence source %s: %s", source_id, stored.summary())
                return
            since = source.last_success_at - OVERLAP if source.last_success_at else None
            stats = await ingest(
                session,
                source.id,
                connector,
                connector.collect(since=since),
                collected_at=started,
                job_id=job.id,
            )
            if connector.full_state:
                stats.resolved = await resolve_missing(
                    session, source_id, collected_since=started, job_id=job.id
                )
            await _mark(session, started, job.id)
        except Exception as error:
            await session.rollback()
            detail = (
                str(error)
                if isinstance(error, (SourceError, CheckFailed))
                else f"Collection failed: {error}"
            )
            log.warning("collect for source %s failed: %s", source_id, detail)
            await record_run(session, source_id, started=started, ok=False, detail=detail)
            await jobs.finish(session, job.id, error=detail)
            return
        await _correlate(session, source_id, started)
        await record_run(session, source_id, started=started, ok=True, detail=stats.summary())
        await jobs.finish(session, job.id, result=stats.as_dict())
        log.info("collected source %s: %s", source_id, stats.summary())


async def run_live(factory: async_sessionmaker[AsyncSession], job: Job) -> None:
    """A live pass (ADR 0021): the events new since the last one, correlated at once.
    It leaves no run behind, one every 30 s would bury the real ones: a failure is said
    on the source, and the next pass waits longer."""
    started = job.started_at or datetime.now(UTC)
    async with factory() as session:
        source = await session.get(Source, job.source_id)
        if source is None:
            await jobs.finish(session, job.id, error="The source no longer exists.")
            return
        source_id = source.id
        cursor = source.live_success_at or source.last_success_at
        source.live_at = started
        await session.commit()
        try:
            connector = build(source)
            if not isinstance(connector, ApiSource) or not connector.live_seconds:
                raise SourceError(f"The {source.connector} connector has no live pass.")
            stats = await ingest(
                session,
                source_id,
                connector,
                connector.collect_live(since=cursor - OVERLAP if cursor else None),
                collected_at=started,
                job_id=job.id,
            )
        except Exception as error:
            await session.rollback()
            detail = (
                str(error)
                if isinstance(error, (SourceError, CheckFailed))
                else f"Live pass failed: {error}"
            )
            log.warning("live pass for source %s failed: %s", source_id, detail)
            # The source says why; the job is not kept, or a tool that is down would
            # leave one every few minutes.
            await session.execute(
                update(Source).where(Source.id == source_id).values(live_error=detail)
            )
            await session.execute(delete(Job).where(Job.id == job.id))
            await session.commit()
            return
        if stats.records:
            # An address in a new alert may be on a feed: "Access from a known malicious
            # address" needs that before correlation, not at the next collection.
            await _mark(session, started, job.id)
            await _correlate(session, source_id, started)
        await session.execute(
            update(Source)
            .where(Source.id == source_id)
            .values(live_success_at=started, live_error=None)
        )
        await session.execute(delete(Job).where(Job.id == job.id))
        await session.commit()
        if stats.records:
            log.info("live pass for source %s: %s", source_id, stats.summary())


def _max_expanded() -> int:
    return int(os.environ.get("LYKOI_IMPORT_MAX_EXPANDED_BYTES", DEFAULT_MAX_EXPANDED_BYTES))


async def _finish_import(
    session: AsyncSession, import_id: uuid.UUID, *, error: str | None, records: int | None
) -> None:
    imported = await session.get(Import, import_id)
    if imported is not None:
        imported.status = "failed" if error else "done"
        imported.error = error
        imported.records = records
        imported.finished_at = datetime.now(UTC)
    await PostgresStore().delete(session, import_id)
    await session.commit()


async def run_import(factory: async_sessionmaker[AsyncSession], job: Job) -> None:
    """Parse an uploaded file (ADR 0011), then resolve what it no longer lists and correlate."""
    started = job.started_at or datetime.now(UTC)
    import_id = uuid.UUID(str(job.params.get("import_id")))
    store = PostgresStore()
    async with factory() as session:
        imported = await session.get(Import, import_id)
        source = await session.get(Source, job.source_id)
        if imported is None or source is None:
            await jobs.finish(session, job.id, error="The import or its source no longer exists.")
            return
        source_id, size = source.id, imported.size_bytes
        imported.status = "processing"
        await session.commit()
        try:
            connector = build(source)
            if not isinstance(connector, FileSource):
                raise SourceError(f"The {source.connector} connector cannot read files.")
            stream = await spool(store.read(session, import_id, size), max_expanded=_max_expanded())
            with stream:
                stats = await ingest(
                    session,
                    source_id,
                    connector,
                    connector.parse(stream),
                    collected_at=started,
                    job_id=job.id,
                )
            if connector.full_state:
                stats.resolved = await resolve_missing(
                    session,
                    source_id,
                    collected_since=started,
                    job_id=job.id,
                    entities=stats.entities,
                )
            await _mark(session, started, job.id)
        except Exception as error:
            await session.rollback()
            known = isinstance(error, (SourceError, ValueError))
            detail = str(error) if known else f"The import failed: {error}"
            log.warning("import %s for source %s failed: %s", import_id, source_id, detail)
            await _finish_import(session, import_id, error=detail, records=None)
            await record_run(session, source_id, started=started, ok=False, detail=detail)
            await jobs.finish(session, job.id, error=detail)
            return
        await _correlate(session, source_id, started)
        await _finish_import(session, import_id, error=None, records=stats.records)
        await record_run(session, source_id, started=started, ok=True, detail=stats.summary())
        await jobs.finish(session, job.id, result=stats.as_dict())
        log.info("imported %s into source %s: %s", import_id, source_id, stats.summary())


RUNNERS = {"collect": run_collect, "live": run_live, "import": run_import, "run": run_import}


async def run_once(factory: async_sessionmaker[AsyncSession], worker_id: str) -> bool:
    """Schedule due work and run one job. Returns whether a job ran."""
    async with factory() as session:
        await jobs.recover_stale(session)
        await jobs.schedule_due(session)
        job = await jobs.claim(session, worker_id, jobs.FOR_WORKER)
    if job is None:
        return False
    await RUNNERS[job.kind](factory, job)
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

    policy = retention.Policy.from_env()
    last_retention: datetime | None = None
    log.info("worker %s started", worker_id)
    while not stop.is_set():
        try:
            now = datetime.now(UTC)
            if last_retention is None or now - last_retention >= RETENTION_EVERY:
                last_retention = now  # once a day per worker; removing twice is harmless
                async with factory() as session:
                    await retention.apply(session, policy, now)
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
