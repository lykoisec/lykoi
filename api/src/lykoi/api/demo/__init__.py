# SPDX-License-Identifier: AGPL-3.0-or-later
"""Demo data: a coherent, invented environment loaded through the real pipeline.

    python -m lykoi.api.demo load [--now 2026-11-21T12:00:00Z] [--scale 1.0]

Records are shaped like each tool's own output and go through the installed
connectors and ``ingest()``, exactly like collected data: nothing is written
to the tables directly. The same seed gives the same demo every time; pass
``--now`` to pin the clock (screenshot tests do).

Loading needs an empty database (no sources) and ``LYKOI_SECRET_KEY``.
It prints a demo admin token once. Never load the demo into a real install.
"""

import asyncio
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from lykoi.api.admin import USER_SCOPES, create_runner_token, create_token
from lykoi.api.demo import wazuh
from lykoi.core import connectors
from lykoi.core.correlation import correlate
from lykoi.core.db import normalise_url
from lykoi.core.db.models import Job, Source
from lykoi.core.ingest import IngestStats, ingest
from lykoi.core.secrets import encrypt

# .invalid never resolves (RFC 2606): the demo sources cannot reach anything.
WAZUH_CONFIG: dict[str, Any] = {
    "manager_url": "https://wazuh.demo.invalid:55000",
    "indexer_url": "https://wazuh.demo.invalid:9200",
    "manager_username": "lykoi-reader",
    "indexer_username": "lykoi-reader",
    "instance": wazuh.INSTANCE,
}
DEMO_SECRETS = {
    "manager_password": "demo-not-a-password",
    "indexer_password": "demo-not-a-password",
}
# Long enough that the worker does not try to collect from the demo sources during a session.
SCHEDULE_MINUTES = 1440


class DemoError(RuntimeError):
    """The demo cannot be loaded here."""


@dataclass(frozen=True)
class Loaded:
    token: str
    stats: IngestStats


async def _source(
    session: AsyncSession,
    name: str,
    config: dict[str, Any],
    *,
    now: datetime,
    ok: bool,
    detail: str,
) -> Source:
    source = Source(
        connector="wazuh",
        name=name,
        mode="connect",
        config=config,
        secrets_encrypted=encrypt(DEMO_SECRETS),
        schedule_minutes=SCHEDULE_MINUTES,
        status="ok" if ok else "error",
        status_detail=detail,
        last_run_at=now if ok else now - timedelta(minutes=15),
        last_success_at=now if ok else now - timedelta(days=3),
    )
    session.add(source)
    await session.flush()
    return source


async def _load(url: str, now: datetime, scale: float) -> IngestStats:
    engine = create_async_engine(normalise_url(url))
    try:
        async with async_sessionmaker(engine, expire_on_commit=False)() as session:
            if await session.scalar(select(func.count()).select_from(Source)):
                raise DemoError(
                    "This database already has sources. Load the demo into an empty install only."
                )
            cls = connectors.get("wazuh")
            if cls is None:
                raise DemoError("The Wazuh connector is not installed.")
            connector = cls.build(WAZUH_CONFIG, DEMO_SECRETS)

            main = await _source(
                session, "Wazuh (demo)", WAZUH_CONFIG, now=now, ok=True, detail="Loading demo data."
            )
            refused = (
                "The Wazuh server API refused the user 'lykoi-reader' (HTTP 401). "
                "Check the user name and password."
            )
            eu = await _source(
                session,
                "Wazuh EU (demo)",
                {
                    **WAZUH_CONFIG,
                    "instance": "wazuh-eu-demo",
                    "manager_url": "https://wazuh-eu.demo.invalid:55000",
                    "indexer_url": "https://wazuh-eu.demo.invalid:9200",
                },
                now=now,
                ok=False,
                detail=refused,
            )
            main_id, eu_id = main.id, eu.id
            await session.commit()

            stats = await ingest(
                session, main_id, connector, wazuh.records(now, scale), collected_at=now
            )
            await correlate(session, now=now)

            main = await session.get(Source, main_id) or main
            main.status_detail = stats.summary()
            session.add_all(
                [
                    Job(
                        source_id=main_id,
                        kind="collect",
                        status="succeeded",
                        params={"demo": True},
                        attempts=1,
                        created_at=now - timedelta(minutes=2),
                        started_at=now - timedelta(minutes=2),
                        finished_at=now,
                        result=stats.as_dict(),
                    ),
                    Job(
                        source_id=eu_id,
                        kind="collect",
                        status="failed",
                        params={"demo": True},
                        attempts=1,
                        created_at=now - timedelta(minutes=15),
                        started_at=now - timedelta(minutes=15),
                        finished_at=now - timedelta(minutes=15),
                        error=refused,
                    ),
                ]
            )
            await session.commit()
            return stats
    finally:
        await engine.dispose()


def load(url: str, now: datetime, scale: float = 1.0) -> Loaded:
    """Load the demo into an empty database and return a demo admin token."""
    stats = asyncio.run(_load(url, now, scale))
    # A Prowler runner that was installed but is not running (ADR 0006): it never calls in.
    create_runner_token(url, "prowler")
    _, token = create_token(url, "demo admin", USER_SCOPES)
    return Loaded(token=token, stats=stats)


__all__ = ["DemoError", "Loaded", "load"]
