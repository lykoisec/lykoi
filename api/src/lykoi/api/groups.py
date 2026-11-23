# SPDX-License-Identifier: AGPL-3.0-or-later
"""Findings grouped by problem (gap G31): one row per CVE, check or rule."""

import uuid
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from sqlalchemy import (
    ColumnElement,
    Subquery,
    and_,
    case,
    distinct,
    exists,
    func,
    or_,
    select,
    tuple_,
)
from sqlalchemy.dialects.postgresql import aggregate_order_by
from sqlalchemy.ext.asyncio import AsyncSession

from lykoi.api.schemas import Exploitation, FindingGroupOut, Severity
from lykoi.connectors.sdk import EntityKind
from lykoi.core.db.models import Entity, Finding, FindingEntity, Source
from lykoi.core.intel import cve_facts
from lykoi.core.problems import kind_of

# Severity order for "worst first": OCSF "other" (99) ranks with unknown.
RANK_SEVERITY: dict[int, Severity] = {
    0: Severity.UNKNOWN,
    1: Severity.INFORMATIONAL,
    2: Severity.LOW,
    3: Severity.MEDIUM,
    4: Severity.HIGH,
    5: Severity.CRITICAL,
    6: Severity.FATAL,
}
SEVERITY_RANK = {severity: rank for rank, severity in RANK_SEVERITY.items()} | {Severity.OTHER: 0}

_rank = case((Finding.severity_id == 99, 0), else_=Finding.severity_id)
_affected = and_(
    FindingEntity.finding_id == Finding.id,
    FindingEntity.finding_time == Finding.time,
    FindingEntity.role == "affected",
)


@dataclass(frozen=True)
class GroupFilters:
    statuses: list[str]
    since: datetime | None = None
    source_id: uuid.UUID | None = None
    entity_kind: EntityKind | None = None
    kind: str | None = None
    q: str | None = None
    key: str | None = None


def _conditions(filters: GroupFilters) -> list[ColumnElement[bool]]:
    conditions: list[ColumnElement[bool]] = [Finding.status.in_(filters.statuses)]
    if filters.since is not None:
        conditions.append(Finding.last_seen >= filters.since)
    if filters.source_id is not None:
        conditions.append(Finding.source_id == filters.source_id)
    if filters.key is not None:
        conditions.append(Finding.problem_key == filters.key)
    if filters.kind == "vulnerability":
        conditions.append(Finding.problem_key.startswith("cve:", autoescape=True))
    elif filters.kind is not None:
        conditions.append(Finding.problem_key.contains(f":{filters.kind}:", autoescape=True))
    if filters.q:
        conditions.append(
            or_(
                Finding.problem_key.icontains(filters.q, autoescape=True),
                Finding.problem_title.icontains(filters.q, autoescape=True),
            )
        )
    if filters.entity_kind is not None:
        conditions.append(
            exists()
            .where(_affected)
            .where(
                FindingEntity.entity_id == Entity.id,
                Entity.kind == filters.entity_kind.value,
            )
        )
    return conditions


def grouped(filters: GroupFilters) -> Subquery:
    """One row per problem: key, rank, counts, times, title and source ids."""
    conditions = _conditions(filters)
    entity_counts = (
        select(
            Finding.problem_key.label("key"),
            func.count(distinct(FindingEntity.entity_id)).label("entities"),
        )
        .join(FindingEntity, _affected)
        .where(*conditions)
        .group_by(Finding.problem_key)
        .subquery()
    )
    groups = (
        select(
            Finding.problem_key.label("key"),
            func.max(_rank).label("rank"),
            func.count().label("findings"),
            func.min(Finding.time).label("first_seen"),
            func.max(Finding.last_seen).label("last_seen"),
            func.array_agg(aggregate_order_by(Finding.problem_title, Finding.last_seen.desc()))[
                1
            ].label("title"),
            func.array_agg(distinct(Finding.source_id)).label("source_ids"),
        )
        .where(*conditions)
        .group_by(Finding.problem_key)
        .subquery()
    )
    return (
        select(groups, func.coalesce(entity_counts.c.entities, 0).label("entities"))
        .outerjoin(entity_counts, entity_counts.c.key == groups.c.key)
        .subquery()
    )


def page_condition(groups: Subquery, after: list[Any]) -> ColumnElement[bool]:
    """Keyset for the order: worst first, then most entities, then key (descending)."""
    rank, entities, key = int(after[0]), int(after[1]), str(after[2])
    return tuple_(groups.c.rank, groups.c.entities, groups.c.key) < tuple_(rank, entities, key)


ORDER = ("rank", "entities", "key")


async def build(
    session: AsyncSession, rows: list[Any], filters: GroupFilters
) -> list[FindingGroupOut]:
    """Turn grouped rows into API objects, with entity kinds and source names."""
    keys = [row.key for row in rows]
    by_kind: dict[str, dict[EntityKind, int]] = defaultdict(dict)
    if keys:
        kind_rows = await session.execute(
            select(Finding.problem_key, Entity.kind, func.count(distinct(Entity.id)))
            .join(FindingEntity, _affected)
            .join(Entity, Entity.id == FindingEntity.entity_id)
            .where(*_conditions(filters), Finding.problem_key.in_(keys))
            .group_by(Finding.problem_key, Entity.kind)
        )
        for key, kind, count in kind_rows:
            by_kind[key][EntityKind(kind)] = count
    source_ids = {sid for row in rows for sid in row.source_ids if sid is not None}
    names: dict[uuid.UUID, str] = {}
    if source_ids:
        named = await session.execute(
            select(Source.id, Source.name).where(Source.id.in_(source_ids))
        )
        names = {source_id: name for source_id, name in named}
    known = await cve_facts(session, [k[4:] for k in keys if k.startswith("cve:")])
    return [
        FindingGroupOut(
            exploitation=Exploitation.model_validate(known[row.key[4:]])
            if row.key.startswith("cve:") and row.key[4:] in known
            else None,
            key=row.key,
            kind=kind_of(row.key),
            title=row.title,
            severity=RANK_SEVERITY.get(row.rank, Severity.UNKNOWN),
            findings=row.findings,
            entities=row.entities,
            entities_by_kind=by_kind[row.key],
            first_seen=row.first_seen,
            last_seen=row.last_seen,
            sources=sorted({names[s] for s in row.source_ids if s in names}),
        )
        for row in rows
    ]
