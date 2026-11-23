# SPDX-License-Identifier: AGPL-3.0-or-later
"""Threat intelligence: keep what intelligence sources list, mark what Lykoi knows (ADR 0017).

``store`` replaces a source's indicators and CVE facts with a collection's.
``match`` finds indicators on existing entities, by their strong identifiers only,
and turns each into a finding of the intelligence source through the normal
ingest; a match the feed no longer lists resolves. Indicators never become
entities.
"""

import uuid
from collections.abc import AsyncIterable, Iterable
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from sqlalchemy import and_, delete, func, insert, select
from sqlalchemy.ext.asyncio import AsyncSession

from lykoi.connectors.sdk import CveFact, Indicator, IntelSource, RawRecord, match_record
from lykoi.core import connectors
from lykoi.core.db.models import (
    CveIntel,
    Entity,
    EntityIdentifier,
    Finding,
    IntelIndicator,
    Source,
)
from lykoi.core.ingest import IngestStats, ingest
from lykoi.core.resolution import resolve_missing

BATCH = 5000


@dataclass
class IntelStats:
    records: int = 0
    indicators: int = 0
    cves: int = 0
    matches: int = 0
    resolved: int = 0
    skipped: int = 0
    entities: set[uuid.UUID] = field(default_factory=set)

    def summary(self) -> str:
        return (
            f"{self.indicators} indicators, {self.cves} CVEs, "
            f"{self.matches} matches, {self.resolved} resolved"
        )

    def as_dict(self) -> dict[str, Any]:
        return {
            "records": self.records,
            "indicators": self.indicators,
            "cves": self.cves,
            "matches": self.matches,
            "resolved": self.resolved,
            "skipped": self.skipped,
        }


def _merge(facts: dict[str, dict[str, Any]], fact: CveFact) -> None:
    """Facts about one CVE from several records of one collection: the known ones win."""
    known = facts.setdefault(fact.cve, {"cve": fact.cve})
    for name, value in fact.model_dump(exclude={"cve"}).items():
        if value is not None:
            known[name] = value


async def _insert(session: AsyncSession, table: Any, rows: list[dict[str, Any]]) -> None:
    for start in range(0, len(rows), BATCH):
        await session.execute(insert(table), rows[start : start + BATCH])


async def _known_cves(session: AsyncSession) -> set[str]:
    """The CVEs some finding names, open or not."""
    rows = await session.scalars(
        select(func.substr(Finding.problem_key, 5))
        .where(Finding.problem_key.like("cve:%"))
        .distinct()
    )
    return {str(cve).upper() for cve in rows}


async def store(
    session: AsyncSession,
    source_id: uuid.UUID,
    connector: IntelSource,
    records: AsyncIterable[RawRecord] | Iterable[RawRecord],
    *,
    collected_at: datetime,
) -> IntelStats:
    """Replace the source's indicators and CVE facts with this collection's."""
    stats = IntelStats()
    indicators: dict[tuple[str, str, str, str], Indicator] = {}
    facts: dict[str, dict[str, Any]] = {}

    async def each() -> AsyncIterable[RawRecord]:
        if isinstance(records, AsyncIterable):
            async for record in records:
                yield record
        else:
            for record in records:
                yield record

    async for record in each():
        stats.records += 1
        try:
            for indicator in connector.indicators(record):
                key = (
                    indicator.identifier.scheme,
                    indicator.identifier.value,
                    indicator.feed,
                    indicator.threat,
                )
                indicators[key] = indicator
            for fact in connector.cve_facts(record):
                _merge(facts, fact)
        except ValueError:
            stats.skipped += 1  # one bad line in a feed never costs the rest

    # Facts about CVEs nobody here has are not kept: EPSS scores every published CVE,
    # 400,000 rows a day, and only the few the estate has matter. KEV entries are kept
    # whole: they are few, and a CVE in KEV found tomorrow must count at once.
    known = await _known_cves(session)
    facts = {cve: f for cve, f in facts.items() if f.get("kev") or cve in known}
    await session.execute(delete(IntelIndicator).where(IntelIndicator.source_id == source_id))
    await session.execute(delete(CveIntel).where(CveIntel.source_id == source_id))
    await _insert(
        session,
        IntelIndicator,
        [
            {
                "source_id": source_id,
                "scheme": i.identifier.scheme,
                "value": i.identifier.value,
                "feed": i.feed,
                "threat": i.threat,
                "confidence": i.confidence,
                "reference": i.reference,
                "url": i.url,
                "first_seen": i.first_seen,
                "collected_at": collected_at,
            }
            for i in indicators.values()
        ],
    )
    await _insert(
        session,
        CveIntel,
        [{"source_id": source_id, "collected_at": collected_at, **f} for f in facts.values()],
    )
    await session.commit()
    stats.indicators, stats.cves = len(indicators), len(facts)
    return stats


async def _intel_sources(session: AsyncSession) -> list[tuple[Source, IntelSource]]:
    from lykoi.core.sources import build

    found: list[tuple[Source, IntelSource]] = []
    for source in (await session.scalars(select(Source).where(Source.enabled.is_(True)))).all():
        cls = connectors.get(source.connector)
        if cls is not None and issubclass(cls, IntelSource):
            connector = build(source)
            if isinstance(connector, IntelSource):
                found.append((source, connector))
    return found


async def match(session: AsyncSession, *, started: datetime, job_id: uuid.UUID) -> IntelStats:
    """Mark every indicator found on an existing entity, for every intelligence source,
    and resolve the marks a source no longer lists. Commits."""
    stats = IntelStats()
    for source, connector in await _intel_sources(session):
        rows = (
            await session.execute(
                select(IntelIndicator)
                .join(
                    EntityIdentifier,
                    and_(
                        EntityIdentifier.scheme == IntelIndicator.scheme,
                        EntityIdentifier.value == IntelIndicator.value,
                        EntityIdentifier.strength == "strong",
                    ),
                )
                .join(Entity, Entity.id == EntityIdentifier.entity_id)
                .where(IntelIndicator.source_id == source.id, Entity.merged_into.is_(None))
                .distinct()
            )
        ).scalars()
        records = [
            RawRecord(
                source=connector.info.name,
                kind="match",
                observed_at=started,
                data=match_record(
                    Indicator(
                        identifier={"scheme": row.scheme, "value": row.value},  # type: ignore[arg-type]
                        feed=row.feed,
                        threat=row.threat,
                        confidence=row.confidence,
                        reference=row.reference,
                        url=row.url,
                    )
                ),
            )
            for row in rows
        ]
        found: IngestStats = await ingest(
            session, source.id, connector, records, collected_at=started, job_id=job_id
        )
        stats.matches += found.findings_new + found.findings_updated
        stats.resolved += await resolve_missing(
            session, source.id, collected_since=started, job_id=job_id
        )
    return stats


async def cve_facts(session: AsyncSession, cves: Iterable[str]) -> dict[str, dict[str, Any]]:
    """What all sources know about these CVEs, merged: in KEV if any says so."""
    wanted = sorted({c.upper() for c in cves})
    if not wanted:
        return {}
    rows = await session.execute(
        select(
            CveIntel.cve,
            func.bool_or(CveIntel.kev),
            func.min(CveIntel.kev_added),
            func.bool_or(CveIntel.ransomware),
            func.max(CveIntel.epss),
            func.max(CveIntel.epss_percentile),
        )
        .where(CveIntel.cve.in_(wanted))
        .group_by(CveIntel.cve)
    )
    return {
        cve: {
            "kev": bool(kev),
            "kev_added": added,
            "ransomware": bool(ransomware),
            "epss": epss,
            "epss_percentile": percentile,
        }
        for cve, kev, added, ransomware, epss, percentile in rows
    }
