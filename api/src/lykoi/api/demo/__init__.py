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
import io
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from lykoi.api.admin import USER_SCOPES, create_runner_token, create_token
from lykoi.api.demo import wazuh, world
from lykoi.connectors.sdk import RawRecord
from lykoi.core import connectors, intel
from lykoi.core.correlation import correlate
from lykoi.core.db import normalise_url
from lykoi.core.db.models import Job, Source
from lykoi.core.ingest import IngestStats, ingest
from lykoi.core.schedule import Every
from lykoi.core.secrets import encrypt

# .invalid never resolves (RFC 2606): the demo sources cannot reach anything.
WAZUH_CONFIG: dict[str, Any] = {
    "manager_url": "https://wazuh.demo.invalid:55000",
    "indexer_url": "https://wazuh.demo.invalid:9200",
    "manager_username": "lykoi-reader",
    "indexer_username": "lykoi-reader",
    "instance": wazuh.INSTANCE,
    # The agents run in the AWS subnet Prowler sees: their private addresses join (ADR 0015).
    "network_scope": f"aws:{world.SUBNET}",
}
DEMO_SECRETS = {
    "manager_password": "demo-not-a-password",
    "indexer_password": "demo-not-a-password",
}
# What the demo sources show. They are marked demo: the worker never collects them.
SCHEDULE = Every(minutes=1440).model_dump()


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
        schedule=SCHEDULE,
        demo=True,
        status="ok" if ok else "error",
        status_detail=detail,
        last_run_at=now if ok else now - timedelta(minutes=15),
        last_success_at=now if ok else now - timedelta(days=3),
    )
    session.add(source)
    await session.flush()
    return source


async def _other(
    session: AsyncSession,
    connector: str,
    name: str,
    mode: str,
    config: dict[str, Any],
    now: datetime,
) -> Source:
    source = Source(
        connector=connector,
        name=name,
        mode=mode,
        config=config,
        schedule=SCHEDULE,
        demo=True,
        status="ok",
        last_run_at=now,
        last_success_at=now,
    )
    session.add(source)
    await session.flush()
    return source


def _built(name: str) -> Any:
    cls = connectors.get(name)
    if cls is None:
        raise DemoError(f"The {name} connector is not installed.")
    return cls.build({}, None)


async def _world(session: AsyncSession, now: datetime) -> None:
    """The same company seen by Prowler, Nuclei and CISA KEV (``world``), through their
    connectors, so the demo shows paths and incidents across sources."""
    aws = await _other(session, "prowler", "AWS production (demo)", "import", {}, now)
    shop = await _other(session, "nuclei", "Shop scan (demo)", "import", {}, now)
    feeds = await _other(
        session,
        "intel",
        "Threat intelligence feeds (demo)",
        "connect",
        # Never reached: the demo stays offline. A collection fails and keeps the facts.
        {"kev_url": "https://kev.demo.invalid/", "epss_url": "https://epss.demo.invalid/"},
        now,
    )
    aws_id, shop_id, feeds_id = aws.id, shop.id, feeds.id
    await session.commit()
    for source_id, connector_name, content in (
        (aws_id, "prowler", world.prowler_report(now)),
        (shop_id, "nuclei", world.nuclei_results(now)),
    ):
        connector = _built(connector_name)
        stats = await ingest(
            session,
            source_id,
            connector,
            list(connector.parse(io.BytesIO(content))),
            collected_at=now,
        )
        source = await session.get(Source, source_id)
        if source is not None:
            source.status_detail = stats.summary()
    intel_connector = _built("intel")
    kev = [
        RawRecord(source="intel", kind="kev", observed_at=now, data=entry)
        for entry in world.kev_records()
    ]
    await intel.store(session, feeds_id, intel_connector, kev, collected_at=now)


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
            await _world(session, now)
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
