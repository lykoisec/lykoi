# SPDX-License-Identifier: AGPL-3.0-or-later
"""Read queries shared by the entity and finding routes."""

import uuid
from collections import defaultdict
from collections.abc import Iterable
from typing import Any

from sqlalchemy import ScalarSelect, and_, case, distinct, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from lykoi.api.schemas import (
    SEVERITY_BY_ID,
    EntitySummary,
    FindingDetail,
    FindingEntityOut,
    FindingOut,
    Severity,
)
from lykoi.connectors.sdk import EntityKind
from lykoi.core.db.models import (
    Entity,
    EntitySource,
    Finding,
    FindingEntity,
    RiskContribution,
    Source,
)


def risk_score() -> ScalarSelect[Any]:
    """Correlated subquery: the sum of an entity's risk contributions."""
    return (
        select(func.coalesce(func.sum(RiskContribution.points), 0))
        .where(RiskContribution.entity_id == Entity.id)
        .scalar_subquery()
    )


def merged_family(ids: list[uuid.UUID]) -> Any:
    """Each entity (root) with itself and every entity merged into it, at any depth."""
    base = select(Entity.id.label("root"), Entity.id.label("member")).where(Entity.id.in_(ids))
    family = base.cte("family", recursive=True)
    merged = Entity.__table__.alias("merged")
    return family.union_all(
        select(family.c.root, merged.c.id).where(merged.c.merged_into == family.c.member)
    )


async def entity_summaries(
    session: AsyncSession, ids: Iterable[uuid.UUID]
) -> dict[uuid.UUID, EntitySummary]:
    ids = list(dict.fromkeys(ids))
    if not ids:
        return {}
    rows = await session.execute(
        select(Entity, risk_score().label("risk")).where(Entity.id.in_(ids))
    )
    open_counts: dict[uuid.UUID, tuple[int, int]] = {}
    rank = case((Finding.severity_id == 99, 0), else_=Finding.severity_id)
    for entity_id, count, worst in await session.execute(
        select(FindingEntity.entity_id, func.count(distinct(Finding.id)), func.max(rank))
        .join(
            Finding,
            and_(
                Finding.id == FindingEntity.finding_id, Finding.time == FindingEntity.finding_time
            ),
        )
        .where(
            FindingEntity.entity_id.in_(ids),
            FindingEntity.role == "affected",
            Finding.status.in_(("new", "in_progress")),
        )
        .group_by(FindingEntity.entity_id)
    ):
        open_counts[entity_id] = (int(count), int(worst))
    sources: dict[uuid.UUID, set[str]] = defaultdict(set)
    family = merged_family(ids)
    for entity_id, name in await session.execute(
        select(family.c.root, Source.name)
        .select_from(family)
        .join(EntitySource, EntitySource.entity_id == family.c.member)
        .join(Source, Source.id == EntitySource.source_id)
        .distinct()
    ):
        sources[entity_id].add(name)
    return {
        entity.id: EntitySummary(
            id=entity.id,
            kind=EntityKind(entity.kind),
            display_name=entity.display_name,
            risk_score=float(risk),
            first_seen=entity.first_seen,
            last_seen=entity.last_seen,
            sources=sorted(sources[entity.id]),
            open_findings=open_counts.get(entity.id, (0, 0))[0],
            worst_severity=(
                SEVERITY_BY_ID.get(open_counts[entity.id][1], Severity.UNKNOWN)
                if entity.id in open_counts
                else None
            ),
        )
        for entity, risk in rows
    }


async def finding_links(
    session: AsyncSession, findings: Iterable[Finding]
) -> dict[uuid.UUID, tuple[list[FindingEntityOut], str | None]]:
    """Linked entities (with role and name) and the source name of each finding."""
    findings = list(findings)
    ids = [f.id for f in findings]
    entities: dict[uuid.UUID, list[FindingEntityOut]] = defaultdict(list)
    names: dict[uuid.UUID, str] = {}
    if ids:
        rows = await session.execute(
            select(
                FindingEntity.finding_id,
                FindingEntity.role,
                Entity.id,
                Entity.kind,
                Entity.display_name,
            )
            .join(Entity, Entity.id == FindingEntity.entity_id)
            .where(FindingEntity.finding_id.in_(ids))
            .distinct()
            .order_by(FindingEntity.finding_id, FindingEntity.role, Entity.id)
        )
        for finding_id, role, entity_id, kind, display_name in rows:
            entities[finding_id].append(
                FindingEntityOut.model_validate(
                    {"id": entity_id, "kind": kind, "display_name": display_name, "role": role}
                )
            )
        source_ids = {f.source_id for f in findings if f.source_id is not None}
        if source_ids:
            named = await session.execute(
                select(Source.id, Source.name).where(Source.id.in_(source_ids))
            )
            names = {source_id: name for source_id, name in named}
    return {
        f.id: (entities[f.id], names.get(f.source_id) if f.source_id else None) for f in findings
    }


Links = tuple[list[FindingEntityOut], str | None]


def _finding_fields(finding: Finding, links: Links) -> dict[str, Any]:
    entities, source_name = links
    return {
        "id": finding.id,
        "time": finding.time,
        "last_seen": finding.last_seen,
        "source_id": finding.source_id,
        "source_name": source_name,
        "class_uid": finding.class_uid,
        "category_uid": finding.category_uid,
        "severity": SEVERITY_BY_ID.get(finding.severity_id, Severity.OTHER),
        "title": finding.title,
        "problem_key": finding.problem_key,
        "status": finding.status,
        "state": finding.state,
        "resolved_at": finding.resolved_at,
        "own_scan_job_id": finding.own_scan_job_id,
        "entity_ids": list(dict.fromkeys(e.id for e in entities)),
        "entities": entities,
    }


def finding_out(finding: Finding, links: Links) -> FindingOut:
    return FindingOut.model_validate(_finding_fields(finding, links))


def finding_detail(finding: Finding, links: Links) -> FindingDetail:
    return FindingDetail.model_validate({**_finding_fields(finding, links), "ocsf": finding.ocsf})
