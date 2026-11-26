# SPDX-License-Identifier: AGPL-3.0-or-later
"""Findings as rules see them: time, techniques, entities and their roles (ADR 0010).

Rules never read a tool's rule numbers: they ask for ATT&CK techniques, severities,
roles and relationships, all from OCSF and the graph.
"""

import uuid
from collections import defaultdict
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime

from sqlalchemy import and_, exists, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from lykoi.core.db.models import Entity, Finding, FindingEntity, Relationship, Source


@dataclass(frozen=True)
class EntityRole:
    id: uuid.UUID
    kind: str
    name: str | None
    role: str


@dataclass(frozen=True)
class Evidence:
    finding_id: uuid.UUID
    finding_time: datetime
    title: str
    severity_id: int
    source: str | None
    state: bool
    entities: tuple[EntityRole, ...] = field(default=())

    def with_role(self, role: str, kind: str | None = None) -> list[EntityRole]:
        return [e for e in self.entities if e.role == role and (kind is None or e.kind == kind)]


def _technique(uid: str) -> object:
    return Finding.ocsf.contains({"finding_info": {"attacks": [{"technique": {"uid": uid}}]}})


async def attach(
    session: AsyncSession, rows: Sequence[tuple[Finding, str | None]]
) -> list[Evidence]:
    ids = [f.id for f, _ in rows]
    roles: dict[uuid.UUID, list[EntityRole]] = defaultdict(list)
    if ids:
        for finding_id, entity_id, kind, name, role in await session.execute(
            select(
                FindingEntity.finding_id,
                Entity.id,
                Entity.kind,
                Entity.display_name,
                FindingEntity.role,
            )
            .join(Entity, Entity.id == FindingEntity.entity_id)
            .where(FindingEntity.finding_id.in_(ids))
        ):
            roles[finding_id].append(EntityRole(entity_id, kind, name, role))
    return [
        Evidence(
            finding_id=f.id,
            finding_time=f.time,
            title=f.title,
            severity_id=f.severity_id,
            source=source,
            state=f.state,
            entities=tuple(roles[f.id]),
        )
        for f, source in rows
    ]


async def with_techniques(
    session: AsyncSession,
    techniques: tuple[str, ...],
    *,
    start: datetime | None = None,
    end: datetime | None = None,
    affected: uuid.UUID | None = None,
    actor: uuid.UUID | None = None,
) -> list[Evidence]:
    """Findings with any of these techniques, optionally on a host and from an actor."""
    query = (
        select(Finding, Source.name)
        .outerjoin(Source, Source.id == Finding.source_id)
        .where(or_(*(_technique(t) for t in techniques)))  # type: ignore[arg-type]
        # Suppressed: by a person, or Lykoi's own scan (ADR 0022). Never evidence.
        .where(Finding.status != "suppressed")
    )
    if start is not None:
        query = query.where(Finding.time >= start)
    if end is not None:
        query = query.where(Finding.time <= end)
    for entity_id, role in ((affected, "affected"), (actor, "actor")):
        if entity_id is not None:
            query = query.where(
                exists().where(
                    FindingEntity.finding_id == Finding.id,
                    FindingEntity.finding_time == Finding.time,
                    FindingEntity.entity_id == entity_id,
                    FindingEntity.role == role,
                )
            )
    rows = [(f, name) for f, name in (await session.execute(query.order_by(Finding.time))).all()]
    return await attach(session, rows)


async def open_vulnerabilities(
    session: AsyncSession, host: uuid.UUID, *, min_severity: int
) -> list[Evidence]:
    """Open vulnerability findings on a host at or above a severity."""
    query = (
        select(Finding, Source.name)
        .outerjoin(Source, Source.id == Finding.source_id)
        .join(
            FindingEntity,
            and_(
                FindingEntity.finding_id == Finding.id,
                FindingEntity.finding_time == Finding.time,
                FindingEntity.entity_id == host,
                FindingEntity.role == "affected",
            ),
        )
        .where(
            Finding.state.is_(True),
            Finding.problem_key.startswith("cve:") | Finding.problem_key.startswith("advisory:"),
            Finding.status.in_(("new", "in_progress")),
            Finding.severity_id >= min_severity,
            Finding.severity_id != 99,
        )
        .order_by(Finding.severity_id.desc(), Finding.time)
    )
    rows = [(f, name) for f, name in (await session.execute(query)).all()]
    return await attach(session, rows)


async def exposed_services(session: AsyncSession, host: uuid.UUID) -> list[tuple[uuid.UUID, str]]:
    """Services the host exposes (relationship ``exposes``), with their names."""
    rows = await session.execute(
        select(Entity.id, Entity.display_name)
        .join(Relationship, Relationship.to_entity_id == Entity.id)
        .where(Relationship.from_entity_id == host, Relationship.kind == "exposes")
    )
    return [(entity_id, name or str(entity_id)) for entity_id, name in rows]


async def indicator_matches(session: AsyncSession, entity: uuid.UUID) -> list[Evidence]:
    """Open threat intelligence matches on an entity: a feed lists it (ADR 0017)."""
    query = (
        select(Finding, Source.name)
        .outerjoin(Source, Source.id == Finding.source_id)
        .join(
            FindingEntity,
            and_(
                FindingEntity.finding_id == Finding.id,
                FindingEntity.finding_time == Finding.time,
                FindingEntity.entity_id == entity,
            ),
        )
        .where(
            Finding.problem_key.contains(":rule:indicator:"),
            Finding.status.in_(("new", "in_progress")),
        )
        .order_by(Finding.time)
    )
    rows = [(f, name) for f, name in (await session.execute(query)).all()]
    return await attach(session, rows)
