# SPDX-License-Identifier: AGPL-3.0-or-later
"""Entities: the unified inventory (ADR 0004)."""

import uuid
from datetime import datetime
from typing import Annotated

from fastapi import APIRouter, HTTPException, Query
from sqlalchemy import and_, exists, or_, select

from lykoi.api.db import Session
from lykoi.api.pagination import count_of, decode, encode
from lykoi.api.problems import not_implemented
from lykoi.api.queries import entity_summaries, finding_links, finding_out, risk_score
from lykoi.api.routes.common import Count, Cursor, EntitiesRead, FindingsRead, IncidentsWrite, Limit
from lykoi.api.schemas import (
    EntityDetail,
    EntitySummary,
    FindingOut,
    IdentifierOut,
    MergeOut,
    MergeRequest,
    Page,
    RelationshipOut,
    RiskContributionOut,
)
from lykoi.connectors.sdk import EntityKind
from lykoi.core.db.models import (
    Entity,
    EntityIdentifier,
    Finding,
    FindingEntity,
    Relationship,
    RiskContribution,
)
from lykoi.core.resolve import canonical

router = APIRouter(tags=["entities"])

RELATIONSHIP_LIMIT = 200


@router.get("/v1/entities")
async def list_entities(
    principal: EntitiesRead,
    session: Session,
    kind: EntityKind | None = None,
    q: Annotated[
        str | None, Query(max_length=200, description="Search names and identifiers.")
    ] = None,
    min_risk: Annotated[float | None, Query(ge=0)] = None,
    source_id: uuid.UUID | None = None,
    count: Count = False,
    limit: Limit = 50,
    cursor: Cursor = None,
) -> Page[EntitySummary]:
    """List entities, most recently seen first. Merged entities are not listed."""
    query = select(Entity.id, Entity.last_seen).where(Entity.merged_into.is_(None))
    if kind is not None:
        query = query.where(Entity.kind == kind.value)
    if q:
        pattern = f"%{q.replace('\\', '\\\\').replace('%', '\\%').replace('_', '\\_')}%"
        query = query.where(
            or_(
                Entity.display_name.ilike(pattern),
                exists().where(
                    EntityIdentifier.entity_id == Entity.id, EntityIdentifier.value.ilike(pattern)
                ),
            )
        )
    if source_id is not None:
        query = query.where(
            exists().where(
                EntityIdentifier.entity_id == Entity.id, EntityIdentifier.source_id == source_id
            )
        )
    if min_risk is not None:
        query = query.where(risk_score() >= min_risk)
    total = await count_of(session, query) if count else None
    after = decode(cursor, 2)
    if after:
        last_seen, last_id = datetime.fromisoformat(after[0]), uuid.UUID(after[1])
        query = query.where(
            or_(
                Entity.last_seen < last_seen,
                and_(Entity.last_seen == last_seen, Entity.id < last_id),
            )
        )
    rows = (
        await session.execute(
            query.order_by(Entity.last_seen.desc(), Entity.id.desc()).limit(limit + 1)
        )
    ).all()
    more = len(rows) > limit
    rows = rows[:limit]
    summaries = await entity_summaries(session, [r.id for r in rows])
    return Page(
        total=total,
        items=[summaries[r.id] for r in rows],
        next_cursor=encode([rows[-1].last_seen.isoformat(), str(rows[-1].id)]) if more else None,
    )


@router.get("/v1/entities/{entity_id}")
async def get_entity(
    entity_id: uuid.UUID, principal: EntitiesRead, session: Session
) -> EntityDetail:
    """One entity with its identifiers, one hop of relationships and its risk breakdown.

    A merged entity answers with its survivor.
    """
    if await session.get(Entity, entity_id) is None:
        raise HTTPException(404, "There is no entity with that ID.")
    entity_id = await canonical(session, entity_id)
    entity = await session.get(Entity, entity_id)
    if entity is None:
        raise HTTPException(404, "There is no entity with that ID.")

    identifiers = (
        await session.scalars(
            select(EntityIdentifier)
            .where(EntityIdentifier.entity_id == entity_id)
            .order_by(EntityIdentifier.strength, EntityIdentifier.scheme, EntityIdentifier.value)
        )
    ).all()
    relationships = (
        await session.scalars(
            select(Relationship)
            .where(
                or_(
                    Relationship.from_entity_id == entity_id, Relationship.to_entity_id == entity_id
                )
            )
            .order_by(Relationship.last_seen.desc())
            .limit(RELATIONSHIP_LIMIT)
        )
    ).all()
    contributions = (
        await session.scalars(
            select(RiskContribution)
            .where(RiskContribution.entity_id == entity_id)
            .order_by(RiskContribution.points.desc())
        )
    ).all()
    others = [
        r.to_entity_id if r.from_entity_id == entity_id else r.from_entity_id for r in relationships
    ]
    summaries = await entity_summaries(session, [entity_id, *others])
    summary = summaries[entity_id]

    return EntityDetail(
        **summary.model_dump(),
        identifiers=[
            IdentifierOut.model_validate(
                {"scheme": i.scheme, "value": i.value, "strength": i.strength}
            )
            for i in identifiers
        ],
        attributes=entity.attributes,
        relationships=[
            RelationshipOut.model_validate(
                {
                    "kind": r.kind,
                    "direction": "outgoing" if r.from_entity_id == entity_id else "incoming",
                    "entity": summaries[other],
                    "first_seen": r.first_seen,
                    "last_seen": r.last_seen,
                }
            )
            for r, other in zip(relationships, others, strict=True)
            if other in summaries
        ],
        risk=[
            RiskContributionOut.model_validate(
                {
                    "domain": c.domain,
                    "points": float(c.points),
                    "reason": c.reason,
                    "finding_id": c.finding_id,
                    "incident_id": c.incident_id,
                }
            )
            for c in contributions
        ],
    )


@router.get("/v1/entities/{entity_id}/findings")
async def list_entity_findings(
    entity_id: uuid.UUID,
    principal: FindingsRead,
    session: Session,
    count: Count = False,
    limit: Limit = 50,
    cursor: Cursor = None,
) -> Page[FindingOut]:
    """Findings linked to an entity (or the entity it was merged into), newest first."""
    if await session.get(Entity, entity_id) is None:
        raise HTTPException(404, "There is no entity with that ID.")
    entity_id = await canonical(session, entity_id)
    query = (
        select(Finding)
        .join(
            FindingEntity,
            and_(
                FindingEntity.finding_id == Finding.id, FindingEntity.finding_time == Finding.time
            ),
        )
        .where(FindingEntity.entity_id == entity_id)
        .distinct()
    )
    total = await count_of(session, query) if count else None
    after = decode(cursor, 2)
    if after:
        time, last_id = datetime.fromisoformat(after[0]), uuid.UUID(after[1])
        query = query.where(
            or_(Finding.time < time, and_(Finding.time == time, Finding.id < last_id))
        )
    rows = list(
        (
            await session.scalars(
                query.order_by(Finding.time.desc(), Finding.id.desc()).limit(limit + 1)
            )
        ).all()
    )
    more = len(rows) > limit
    rows = rows[:limit]
    links = await finding_links(session, rows)
    return Page(
        total=total,
        items=[finding_out(f, links[f.id]) for f in rows],
        next_cursor=encode([rows[-1].time.isoformat(), str(rows[-1].id)]) if more else None,
    )


@router.post("/v1/entities/{entity_id}/merges", status_code=201)
async def merge_entities(
    entity_id: uuid.UUID, body: MergeRequest, principal: IncidentsWrite
) -> MergeOut:
    """Merge another entity into this one by hand. Recorded and reversible."""
    raise not_implemented()


@router.post("/v1/entity-merges/{merge_id}/undo")
async def undo_merge(merge_id: uuid.UUID, principal: IncidentsWrite) -> MergeOut:
    """Split a merged entity back out."""
    raise not_implemented()
