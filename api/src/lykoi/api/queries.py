# SPDX-License-Identifier: AGPL-3.0-or-later
"""Read queries shared by the entity and finding routes."""

import uuid
from collections import defaultdict
from collections.abc import Iterable
from typing import Any

from sqlalchemy import ScalarSelect, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from lykoi.api.schemas import SEVERITY_BY_ID, EntitySummary, FindingDetail, FindingOut, Severity
from lykoi.connectors.sdk import EntityKind
from lykoi.core.db.models import (
    Entity,
    EntityIdentifier,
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


async def entity_summaries(
    session: AsyncSession, ids: Iterable[uuid.UUID]
) -> dict[uuid.UUID, EntitySummary]:
    ids = list(dict.fromkeys(ids))
    if not ids:
        return {}
    rows = await session.execute(
        select(Entity, risk_score().label("risk")).where(Entity.id.in_(ids))
    )
    sources: dict[uuid.UUID, set[str]] = defaultdict(set)
    for entity_id, name in await session.execute(
        select(EntityIdentifier.entity_id, Source.name)
        .join(Source, Source.id == EntityIdentifier.source_id)
        .where(EntityIdentifier.entity_id.in_(ids))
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
        )
        for entity, risk in rows
    }


async def finding_entity_ids(
    session: AsyncSession, ids: Iterable[uuid.UUID]
) -> dict[uuid.UUID, list[uuid.UUID]]:
    linked: dict[uuid.UUID, list[uuid.UUID]] = defaultdict(list)
    ids = list(ids)
    if ids:
        for finding_id, entity_id in await session.execute(
            select(FindingEntity.finding_id, FindingEntity.entity_id)
            .where(FindingEntity.finding_id.in_(ids))
            .distinct()
            .order_by(FindingEntity.finding_id, FindingEntity.entity_id)
        ):
            linked[finding_id].append(entity_id)
    return linked


def _finding_fields(finding: Finding, entity_ids: list[uuid.UUID]) -> dict[str, Any]:
    return {
        "id": finding.id,
        "time": finding.time,
        "last_seen": finding.last_seen,
        "source_id": finding.source_id,
        "class_uid": finding.class_uid,
        "category_uid": finding.category_uid,
        "severity": SEVERITY_BY_ID.get(finding.severity_id, Severity.OTHER),
        "title": finding.title,
        "problem_key": finding.problem_key,
        "status": finding.status,
        "entity_ids": entity_ids,
    }


def finding_out(finding: Finding, entity_ids: list[uuid.UUID]) -> FindingOut:
    return FindingOut.model_validate(_finding_fields(finding, entity_ids))


def finding_detail(finding: Finding, entity_ids: list[uuid.UUID]) -> FindingDetail:
    return FindingDetail.model_validate(
        {**_finding_fields(finding, entity_ids), "ocsf": finding.ocsf}
    )
