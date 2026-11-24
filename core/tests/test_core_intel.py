# SPDX-License-Identifier: AGPL-3.0-or-later
"""Threat intelligence (ADR 0017): indicators mark what exists, KEV and EPSS weigh CVEs."""

import asyncio
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable, Iterable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, ClassVar

import httpx
import pytest
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from lykoi.connectors.intel import AbuseChConnector, IntelFeedsConnector
from lykoi.connectors.intel.abusech import THREATFOX_EXPORT, URLHAUS_EXPORT
from lykoi.connectors.intel.connector import EPSS_URL, KEV_URL
from lykoi.connectors.sdk import (
    ConnectorInfo,
    EntityKind,
    EntityRef,
    Identifier,
    Indicator,
    IntelSource,
    RawRecord,
)
from lykoi.connectors.sdk.testing import load_recorded
from lykoi.connectors.wazuh import WazuhConnector
from lykoi.core import connectors, intel, risk
from lykoi.core.db.models import (
    CveIntel,
    Entity,
    Finding,
    IntelIndicator,
    RiskContribution,
    Source,
)
from lykoi.core.ingest import ingest
from lykoi.core.resolve import resolve

ROOT = Path(__file__).resolve().parents[2]
NOW = datetime(2026, 11, 23, 12, 0, tzinfo=UTC)
WAZUH = {
    "manager_url": "https://wazuh.example:55000",
    "indexer_url": "https://wazuh.example:9200",
    "manager_username": "reader",
    "indexer_username": "reader",
    "instance": "wazuh-lab",
}


def run[T](url: str, scenario: Callable[[AsyncSession], Awaitable[T]]) -> T:
    async def _go() -> T:
        engine = create_async_engine(url)
        try:
            async with async_sessionmaker(engine, expire_on_commit=False)() as session:
                return await scenario(session)
        finally:
            await engine.dispose()

    return asyncio.run(_go())


async def _source(session: AsyncSession, connector: str, mode: str = "connect") -> uuid.UUID:
    source = Source(connector=connector, name=f"{connector}-{uuid.uuid4().hex[:6]}", mode=mode)
    session.add(source)
    await session.commit()
    return source.id


LISTED: list[Indicator] = []


class ListFeed(IntelSource):
    """An intelligence source whose feed is whatever the test puts in LISTED."""

    info: ClassVar[ConnectorInfo] = ConnectorInfo(
        name="listfeed", version="0", supported_source_versions=">=0"
    )

    async def collect(self, *, since: datetime | None = None) -> AsyncIterator[RawRecord]:
        for n, _ in enumerate(LISTED):
            yield RawRecord(source="listfeed", kind="ioc", observed_at=NOW, data={"n": n})

    def indicators(self, record: RawRecord) -> Iterable[Indicator]:
        return [LISTED[int(str(record.data["n"]))]]


@pytest.fixture
def listfeed(monkeypatch: pytest.MonkeyPatch) -> Iterable[None]:
    known = dict(connectors.available())
    monkeypatch.setattr(connectors, "available", lambda: {**known, "listfeed": ListFeed})
    LISTED.clear()
    yield
    LISTED.clear()


def c2(address: str) -> Indicator:
    return Indicator(
        identifier=Identifier(scheme="ip", value=address),
        feed="ThreatFox",
        threat="Cobalt Strike C2",
        confidence=90,
        reference="https://threatfox.abuse.ch/ioc/1/",
    )


def test_an_indicator_marks_an_address_that_exists_and_resolves_when_unlisted(
    fresh_database_url: str, listfeed: None
) -> None:
    async def scenario(session: AsyncSession) -> dict[str, Any]:
        feed = await _source(session, "listfeed")
        known = await resolve(
            session,
            EntityRef(
                kind=EntityKind.IP, identifiers=(Identifier(scheme="ip", value="203.0.113.45"),)
            ),
            source_id=None,
            seen=NOW,
        )
        await session.commit()
        LISTED.extend([c2("203.0.113.45"), c2("198.51.100.9")])  # one known, one not
        connector = ListFeed()
        stored = await intel.store(session, feed, connector, connector.collect(), collected_at=NOW)
        first = await intel.match(session, started=NOW, job_id=uuid.uuid4())
        title = (await session.scalars(select(Finding.title))).one()
        await risk.recompute(session)
        points = await session.scalar(
            select(RiskContribution.domain).where(RiskContribution.entity_id == known)
        )
        LISTED.clear()  # the feed stops listing it
        later = NOW + timedelta(days=1)
        await intel.store(session, feed, connector, connector.collect(), collected_at=later)
        second = await intel.match(session, started=later, job_id=uuid.uuid4())
        return {
            "stored": stored.indicators,
            "entities": await session.scalar(select(func.count()).select_from(Entity)),
            "first": first.matches,
            "title": title,
            "domain": points,
            "resolved": second.resolved,
            "status": await session.scalar(select(Finding.status)),
            "left": await session.scalar(select(func.count()).select_from(IntelIndicator)),
        }

    result = run(fresh_database_url, scenario)

    assert result["stored"] == 2 and result["first"] == 1
    assert result["entities"] == 1  # the unknown address never became an entity
    assert result["title"] == "Known malicious address: 203.0.113.45 (ThreatFox: Cobalt Strike C2)"
    assert result["domain"] == "threat_intel"
    assert result["resolved"] == 1 and result["status"] == "resolved"
    assert result["left"] == 0  # a collection replaces the source's indicators


def test_kev_makes_a_cve_critical_wherever_it_is_found(fresh_database_url: str) -> None:
    def feeds(request: httpx.Request) -> httpx.Response:
        fixtures = ROOT / "connectors" / "intel" / "tests" / "fixtures"
        name = {KEV_URL: "kev.json", EPSS_URL: "epss.csv"}.get(str(request.url))
        return (
            httpx.Response(200, content=(fixtures / name).read_bytes())
            if name
            else httpx.Response(404)
        )

    async def scenario(session: AsyncSession) -> list[tuple[float, str]]:
        lab = await _source(session, "wazuh")
        wazuh = WazuhConnector.build(WAZUH, {"manager_password": "x", "indexer_password": "y"})
        records = load_recorded(
            ROOT / "connectors" / "wazuh" / "tests" / "fixtures" / "lab-4.14.9.jsonl"
        )
        await ingest(session, lab, wazuh, records, collected_at=NOW)
        feed = await _source(session, "intel")
        connector = IntelFeedsConnector()
        connector.transport = httpx.MockTransport(feeds)
        await intel.store(session, feed, connector, connector.collect(), collected_at=NOW)
        # EPSS is kept only for CVEs a finding names; KEV entries are kept whole.
        named = {
            str(k)[4:]
            for k in await session.scalars(
                select(Finding.problem_key).where(Finding.problem_key.like("cve:%"))
            )
        }
        stray = await session.scalar(
            select(func.count())
            .select_from(CveIntel)
            .where(CveIntel.kev.is_not(True), CveIntel.cve.not_in(named))
        )
        assert stray == 0
        assert (await session.scalar(select(func.count()).select_from(CveIntel)) or 0) < 40
        await risk.recompute(session)
        await session.commit()
        rows = await session.execute(
            select(RiskContribution.points, RiskContribution.reason).where(
                RiskContribution.reason.contains("CVE-2026-111497")
            )
        )
        return [(float(p), r) for p, r in rows]

    found = run(fresh_database_url, scenario)

    # A brotli flaw Wazuh rates high on two agents; CISA lists it as exploited.
    assert len(found) == 2
    for points, reason in found:
        assert reason.startswith("Critical: CVE-2026-111497")
        assert "exploited in the wild, CISA KEV" in reason
        assert points == 10.0


def test_exploitation_weighs_a_cve_and_says_why() -> None:
    assert risk.exploited(3, {"kev": True, "ransomware": True}) == (
        5,
        "exploited in the wild, CISA KEV, used in ransomware",
    )
    assert risk.exploited(2, {"kev": False, "epss": 0.62}) == (
        4,
        "EPSS 0.62: likely to be exploited",
    )
    assert risk.exploited(5, {"kev": False, "epss": 0.62}) == (5, "")  # already above
    assert risk.exploited(3, {"kev": False, "epss": 0.1}) == (3, "")
    assert risk.exploited(3, None) == (3, "")


def test_abusech_marks_an_address_and_a_domain_lykoi_knows(
    fresh_database_url: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    import io
    import zipfile

    from lykoi.core.secrets import encrypt, generate_key

    monkeypatch.setenv("LYKOI_SECRET_KEY", generate_key())
    key = "0f" * 24
    fixtures = ROOT / "connectors" / "intel" / "tests" / "fixtures"

    def export(name: str) -> bytes:
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            archive.writestr("full.csv", (fixtures / name).read_text())
        return buffer.getvalue()

    exports = {
        THREATFOX_EXPORT.format(key=key): export("threatfox.csv"),
        URLHAUS_EXPORT.format(key=key): export("urlhaus.csv"),
    }

    async def scenario(session: AsyncSession) -> list[str]:
        # The key is stored encrypted, as the API stores it: matching builds the source.
        source = Source(
            connector="abusech",
            name="abuse.ch",
            mode="connect",
            secrets_encrypted=encrypt({"auth_key": key}),
        )
        session.add(source)
        await session.commit()
        feed = source.id
        for ref in (
            EntityRef(
                kind=EntityKind.IP, identifiers=(Identifier(scheme="ip", value="198.51.100.7"),)
            ),
            EntityRef(
                kind=EntityKind.DOMAIN,
                identifiers=(Identifier(scheme="fqdn", value="files.example.org"),),
            ),
            EntityRef(
                kind=EntityKind.HOST,
                identifiers=(Identifier(scheme="fqdn", value="c2.example.net"),),
            ),
        ):
            await resolve(session, ref, source_id=None, seen=NOW)
        await session.commit()
        connector = AbuseChConnector.build({}, {"auth_key": key})
        connector.transport = httpx.MockTransport(
            lambda request: httpx.Response(200, content=exports[str(request.url)])
        )
        await intel.store(session, feed, connector, connector.collect(), collected_at=NOW)
        await intel.match(session, started=NOW, job_id=uuid.uuid4())
        return sorted((await session.scalars(select(Finding.title))).all())

    titles = run(fresh_database_url, scenario)

    # A host merely named c2.example.net is not that domain: names are weak on hosts.
    assert titles == [
        "Address hosts a known malicious URL (URLhaus: Malware download)",
        "Domain hosts a known malicious URL (URLhaus: Malware download)",
        "Known malicious address: 198.51.100.7 (ThreatFox: XWorm C2)",
    ]
