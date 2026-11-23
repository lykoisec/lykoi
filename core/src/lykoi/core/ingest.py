# SPDX-License-Identifier: AGPL-3.0-or-later
"""Store what a connector reads: entities, relationships and findings.

Each record goes through the connector's ``entities`` and ``normalize``.
Entities are resolved (ADR 0004); findings are deduplicated by their OCSF
``finding_info.uid`` per source and linked to the record's entities with
their role. A record that fails to map is counted and skipped, so one bad
record never stops a sync.
"""

import logging
import uuid
from collections.abc import AsyncIterable, Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel
from sqlalchemy import and_, case, func, insert, select, text, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from lykoi.connectors.sdk import Connector, EntityRef, RawRecord, RelationshipRef
from lykoi.core.db.models import Finding, FindingEntity, Relationship
from lykoi.core.problems import problem_columns
from lykoi.core.resolution import RESOLVED_PROBLEM_TITLE, RESOLVED_TITLE, is_state
from lykoi.core.resolve import resolve

log = logging.getLogger(__name__)

COMMIT_EVERY = 200

_STATUS = {1: "new", 2: "in_progress", 3: "suppressed", 4: "resolved"}


@dataclass
class IngestStats:
    records: int = 0
    skipped: int = 0
    findings_new: int = 0
    findings_updated: int = 0
    relationships: int = 0
    entities: set[uuid.UUID] = field(default_factory=set)
    resolved: int = 0

    def as_dict(self) -> dict[str, int]:
        """What a run did, stored with its job (gap G10)."""
        return {
            "records": self.records,
            "skipped": self.skipped,
            "entities": len(self.entities),
            "findings_new": self.findings_new,
            "findings_updated": self.findings_updated,
            "relationships": self.relationships,
            "resolved": self.resolved,
        }

    def summary(self) -> str:
        return (
            f"{self.records} records, {len(self.entities)} entities, "
            f"{self.findings_new} new and {self.findings_updated} updated findings"
            + (f", {self.resolved} resolved" if self.resolved else "")
            + (f", {self.skipped} records skipped" if self.skipped else "")
        )


@dataclass
class _Context:
    session: AsyncSession
    source_id: uuid.UUID
    stats: IngestStats
    collected_at: datetime
    job_id: uuid.UUID | None = None
    resolved: dict[tuple[str, ...], uuid.UUID] = field(default_factory=dict)
    facts: dict[tuple[str, ...], set[tuple[str | None, str]]] = field(default_factory=dict)
    partitions: set[str] = field(default_factory=set)


def _key(ref: EntityRef) -> tuple[str, ...]:
    return (ref.kind.value, *sorted(f"{i.scheme}={i.value}" for i in ref.identifiers))


async def _entity(ctx: _Context, ref: EntityRef, seen: datetime) -> uuid.UUID:
    key = _key(ref)
    # A reference that brings facts or a name (the resource's own record) is resolved
    # again even if a bare one (a relationship's end) was seen first in this import.
    facts = (ref.display_name, repr(sorted(ref.attributes.items())))
    if key not in ctx.resolved or (
        (ref.attributes or ref.display_name) and facts not in ctx.facts.setdefault(key, set())
    ):
        ctx.resolved[key] = await resolve(ctx.session, ref, source_id=ctx.source_id, seen=seen)
        ctx.facts.setdefault(key, set()).add(facts)
    ctx.stats.entities.add(ctx.resolved[key])
    return ctx.resolved[key]


async def _relationship(ctx: _Context, rel: RelationshipRef, seen: datetime) -> None:
    source = await _entity(ctx, rel.source_entity, seen)
    target = await _entity(ctx, rel.target_entity, seen)
    if source == target:
        return
    await ctx.session.execute(
        pg_insert(Relationship)
        .values(
            kind=rel.kind.value,
            from_entity_id=source,
            to_entity_id=target,
            source_id=ctx.source_id,
            first_seen=seen,
            last_seen=seen,
        )
        .on_conflict_do_update(
            constraint="uq_relationships_kind_from_to",
            set_={
                "last_seen": func.greatest(Relationship.last_seen, seen),
                "first_seen": func.least(Relationship.first_seen, seen),
            },
        )
    )
    ctx.stats.relationships += 1


async def _finding(
    ctx: _Context, connector: str, model: BaseModel, links: list[tuple[uuid.UUID, str]]
) -> None:
    body: dict[str, Any] = model.model_dump(mode="json", exclude_none=True)
    info = body.get("finding_info") or {}
    dedup_key = str(info.get("uid") or "")
    if not dedup_key:
        raise ValueError("finding has no finding_info.uid")
    time = datetime.fromtimestamp(int(body["time"]) / 1000, tz=UTC)
    values = {
        "class_uid": int(body["class_uid"]),
        "category_uid": int(body.get("category_uid", 2)),
        "severity_id": int(body["severity_id"]),
        "title": str(info.get("title") or dedup_key)[:1000],
        **problem_columns(body, connector, dedup_key),
        "state": is_state(body),
        "last_collected_at": ctx.collected_at,
        "ocsf": body,
    }

    existing = (
        await ctx.session.execute(
            select(Finding.id, Finding.time).where(
                Finding.source_id == ctx.source_id, Finding.dedup_key == dedup_key
            )
        )
    ).first()
    if existing is not None:
        finding_id, finding_time = existing
        await ctx.session.execute(
            update(Finding)
            .where(Finding.id == finding_id, Finding.time == finding_time)
            .values(
                **values,
                last_seen=func.greatest(Finding.last_seen, time),
                # A state finding seen again after it was resolved is open again.
                status=case(
                    (and_(Finding.status == "resolved", Finding.state), "new"),
                    else_=Finding.status,
                ),
                resolved_at=case(
                    (and_(Finding.status == "resolved", Finding.state), None),
                    else_=Finding.resolved_at,
                ),
            )
        )
        ctx.stats.findings_updated += 1
    else:
        month = time.strftime("%Y_%m")
        if month not in ctx.partitions:
            await ctx.session.execute(
                text("SELECT lykoi_ensure_findings_partition(:ts)"), {"ts": time}
            )
            ctx.partitions.add(month)
        new_id = await ctx.session.scalar(
            insert(Finding)
            .values(
                **values,
                time=time,
                last_seen=time,
                source_id=ctx.source_id,
                dedup_key=dedup_key,
                status=_STATUS.get(int(body.get("status_id", 1)), "new"),
            )
            .returning(Finding.id)
        )
        if new_id is None:
            raise RuntimeError("finding insert returned no id")
        finding_id, finding_time = new_id, time
        ctx.stats.findings_new += 1

    for entity_id, role in links:
        await ctx.session.execute(
            pg_insert(FindingEntity)
            .values(
                finding_id=finding_id, finding_time=finding_time, entity_id=entity_id, role=role
            )
            .on_conflict_do_nothing()
        )


async def _record(ctx: _Context, connector: Connector, record: RawRecord) -> None:
    refs = list(connector.entities(record))
    findings = list(connector.normalize(record))
    links: list[tuple[uuid.UUID, str]] = []
    for ref in refs:
        if isinstance(ref, EntityRef):
            links.append((await _entity(ctx, ref, record.observed_at), ref.role))
        else:
            await _relationship(ctx, ref, record.observed_at)
    for model in findings:
        await _finding(ctx, connector.info.name, model, links)
    for key in connector.resolves(record):
        await _resolve(ctx, key)


async def _resolve(ctx: _Context, dedup_key: str) -> None:
    """The source says this finding is fixed, for example a passing check (ADR 0012)."""
    result = await ctx.session.execute(
        update(Finding)
        .where(
            Finding.source_id == ctx.source_id,
            Finding.dedup_key == dedup_key,
            Finding.status.in_(("new", "in_progress")),
        )
        .values(
            status="resolved",
            resolved_at=func.now(),
            resolved_job_id=ctx.job_id,
            title=RESOLVED_TITLE,
            problem_title=RESOLVED_PROBLEM_TITLE,
        )
    )
    ctx.stats.resolved += int(result.rowcount)  # type: ignore[attr-defined]


async def ingest(
    session: AsyncSession,
    source_id: uuid.UUID,
    connector: Connector,
    records: AsyncIterable[RawRecord] | Iterable[RawRecord],
    *,
    collected_at: datetime | None = None,
    job_id: uuid.UUID | None = None,
) -> IngestStats:
    """Store every record. Commits every ``COMMIT_EVERY`` records and at the end.

    ``collected_at`` marks every state finding seen, so the ones not seen can be
    resolved after a full collection (lykoi.core.resolution). Findings a record
    says are fixed (``Connector.resolves``) are resolved by ``job_id``.
    """
    ctx = _Context(
        session, source_id, IngestStats(), collected_at or datetime.now(UTC), job_id=job_id
    )

    async def handle(record: RawRecord) -> None:
        ctx.stats.records += 1
        try:
            async with session.begin_nested():
                await _record(ctx, connector, record)
        except Exception:
            # The savepoint undid this record's rows: forget what was cached from it.
            ctx.resolved.clear()
            ctx.partitions.clear()
            ctx.stats.skipped += 1
            log.warning(
                "record of kind %s from %s skipped", record.kind, record.source, exc_info=True
            )
        if ctx.stats.records % COMMIT_EVERY == 0:
            await session.commit()

    if isinstance(records, AsyncIterable):
        async for record in records:
            await handle(record)
    else:
        for record in records:
            await handle(record)
    await session.commit()
    return ctx.stats
