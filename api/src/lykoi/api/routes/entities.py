# SPDX-License-Identifier: AGPL-3.0-or-later
"""Entities: the unified inventory (ADR 0004)."""

import uuid
from datetime import datetime
from typing import Annotated, Any, Literal

from fastapi import APIRouter, HTTPException, Query, Response
from sqlalchemy import ColumnElement, and_, case, exists, func, literal, or_, select, tuple_
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import aliased

from lykoi.api.db import Session
from lykoi.api.external import entity_links
from lykoi.api.groups import SEVERITY_RANK
from lykoi.api.pagination import count_of, decode, encode
from lykoi.api.queries import entity_summaries, finding_links, finding_out, risk_score
from lykoi.api.routes.common import Count, Cursor, EntitiesRead, FindingsRead, IncidentsWrite, Limit
from lykoi.api.schemas import (
    EntityDetail,
    EntityFacets,
    EntityGraph,
    EntitySummary,
    FindingOut,
    GraphEdge,
    GraphNode,
    IdentifierOut,
    MergeOut,
    MergeRequest,
    MergeSuggestion,
    Page,
    RelationshipOut,
    RiskContributionOut,
)
from lykoi.connectors.sdk import EntityKind
from lykoi.core.db.models import (
    Entity,
    EntityIdentifier,
    EntityMerge,
    EntitySource,
    Finding,
    FindingEntity,
    MergeDismissal,
    Relationship,
    RiskContribution,
)
from lykoi.core.resolve import MergeError, canonical, merge_by_hand, undo

router = APIRouter(tags=["entities"])

RELATIONSHIP_LIMIT = 200
# Relationships read per hop while walking a graph: enough for an account with thousands
# of resources to keep its worst ones, bounded so one request stays cheap.
GRAPH_SCAN = 5000


def _filters(
    kind: EntityKind | None,
    q: str | None,
    source_id: uuid.UUID | None,
    min_risk: float | None,
    *,
    with_kind: bool = True,
) -> list[ColumnElement[bool]]:
    conditions: list[ColumnElement[bool]] = [Entity.merged_into.is_(None)]
    if kind is not None and with_kind:
        conditions.append(Entity.kind == kind.value)
    if q:
        pattern = f"%{q.replace('\\', '\\\\').replace('%', '\\%').replace('_', '\\_')}%"
        conditions.append(
            or_(
                Entity.display_name.ilike(pattern),
                exists().where(
                    EntityIdentifier.entity_id == Entity.id, EntityIdentifier.value.ilike(pattern)
                ),
            )
        )
    if source_id is not None:
        merged = aliased(Entity)
        conditions.append(
            exists().where(
                EntitySource.source_id == source_id,
                or_(
                    EntitySource.entity_id == Entity.id,
                    EntitySource.entity_id.in_(
                        select(merged.id).where(merged.merged_into == Entity.id)
                    ),
                ),
            )
        )
    if min_risk is not None:
        conditions.append(risk_score() >= min_risk)
    return conditions


Search = Annotated[
    str | None, Query(max_length=200, description="Search names and every identifier.")
]


@router.get("/v1/entities")
async def list_entities(
    principal: EntitiesRead,
    session: Session,
    kind: EntityKind | None = None,
    q: Search = None,
    min_risk: Annotated[float | None, Query(ge=0)] = None,
    source_id: uuid.UUID | None = None,
    sort: Annotated[
        Literal["risk", "last_seen"],
        Query(description="`risk`: highest risk first. `last_seen`: most recently seen first."),
    ] = "risk",
    count: Count = False,
    limit: Limit = 50,
    cursor: Cursor = None,
) -> Page[EntitySummary]:
    """List entities, highest risk first by default. Merged entities are not listed."""
    rows_query = (
        select(Entity.id, Entity.last_seen, risk_score().label("risk"))
        .where(*_filters(kind, q, source_id, min_risk))
        .subquery()
    )
    query = select(rows_query)
    total = await count_of(session, query) if count else None
    order = (
        [rows_query.c.risk, rows_query.c.last_seen, rows_query.c.id]
        if sort == "risk"
        else [rows_query.c.last_seen, rows_query.c.id]
    )
    after = decode(cursor, len(order))
    if after:
        values: list[Any] = (
            [float(after[0]), datetime.fromisoformat(after[1]), uuid.UUID(after[2])]
            if sort == "risk"
            else [datetime.fromisoformat(after[0]), uuid.UUID(after[1])]
        )
        query = query.where(tuple_(*order) < tuple_(*(literal(v) for v in values)))
    rows = (
        await session.execute(query.order_by(*(c.desc() for c in order)).limit(limit + 1))
    ).all()
    more = len(rows) > limit
    rows = rows[:limit]
    summaries = await entity_summaries(session, [r.id for r in rows])
    next_cursor = None
    if more:
        last = rows[-1]
        keys = [last.last_seen.isoformat(), str(last.id)]
        next_cursor = encode([float(last.risk), *keys] if sort == "risk" else keys)
    return Page(total=total, items=[summaries[r.id] for r in rows], next_cursor=next_cursor)


# Declared before /v1/entities/{entity_id}, which would otherwise match "facets".
@router.get("/v1/entities/facets")
async def entity_facets(
    principal: EntitiesRead,
    session: Session,
    q: Search = None,
    min_risk: Annotated[float | None, Query(ge=0)] = None,
    source_id: uuid.UUID | None = None,
) -> EntityFacets:
    """How many entities of each kind match the filters, for the inventory's tabs (G28)."""
    kinds = {
        EntityKind(kind): int(n)
        for kind, n in await session.execute(
            select(Entity.kind, func.count())
            .where(*_filters(None, q, source_id, min_risk))
            .group_by(Entity.kind)
        )
    }
    return EntityFacets(total=sum(kinds.values()), kinds=kinds)


def _badness(summary: EntitySummary) -> tuple[int, int, float]:
    """Sort key, worst first: severity, then open findings, then risk."""
    rank = SEVERITY_RANK.get(summary.worst_severity, 0) if summary.worst_severity else -1
    return (-rank, -summary.open_findings, -summary.risk_score)


@router.get("/v1/entities/{entity_id}/graph")
async def get_entity_graph(
    entity_id: uuid.UUID,
    principal: EntitiesRead,
    session: Session,
    depth: Annotated[int, Query(ge=1, le=3, description="Relationships away from it.")] = 1,
    limit: Annotated[int, Query(ge=2, le=300, description="Most entities, it included.")] = 150,
) -> EntityGraph:
    """The entities within ``depth`` relationships of this one, and the relationships
    between them. Past ``limit``, each hop keeps its worst entities first, so a
    critical one is never the one left out. A merged entity answers with its survivor.
    """
    if await session.get(Entity, entity_id) is None:
        raise HTTPException(404, "There is no entity with that ID.")
    root = await canonical(session, entity_id)
    hops: dict[uuid.UUID, int] = {root: 0}
    frontier = {root}
    truncated = False
    for hop in range(1, depth + 1):
        if not frontier:
            break
        reached = (
            await session.execute(
                select(Relationship.from_entity_id, Relationship.to_entity_id)
                .where(
                    or_(
                        Relationship.from_entity_id.in_(frontier),
                        Relationship.to_entity_id.in_(frontier),
                    )
                )
                .order_by(Relationship.last_seen.desc(), Relationship.id)
                .limit(GRAPH_SCAN)
            )
        ).all()
        truncated = truncated or len(reached) == GRAPH_SCAN
        new = {e for pair in reached for e in pair if e not in hops}
        room = limit - len(hops)
        if len(new) > room:
            truncated = True
            ranked = sorted(
                (await entity_summaries(session, new)).values(),
                key=lambda s: (*_badness(s), str(s.id)),
            )
            new = {s.id for s in ranked[:room]}
        for other in new:
            hops[other] = hop
        frontier = new

    summaries = await entity_summaries(session, hops)
    ids = list(summaries)
    edges = (
        await session.scalars(
            select(Relationship)
            .where(Relationship.from_entity_id.in_(ids), Relationship.to_entity_id.in_(ids))
            .order_by(Relationship.last_seen.desc(), Relationship.id)
            .limit(GRAPH_SCAN)
        )
    ).all()
    return EntityGraph(
        root=root,
        depth=depth,
        nodes=[
            GraphNode(**summary.model_dump(), hop=hops[summary.id])
            for summary in sorted(
                summaries.values(), key=lambda s: (hops[s.id], *_badness(s), str(s.id))
            )
        ],
        edges=[
            GraphEdge.model_validate(
                {
                    "source": r.from_entity_id,
                    "target": r.to_entity_id,
                    "kind": r.kind,
                    "first_seen": r.first_seen,
                    "last_seen": r.last_seen,
                }
            )
            for r in edges
        ],
        truncated=truncated,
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
        external_links=await entity_links(session, entity_id),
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
    open_only: Annotated[
        bool, Query(alias="open", description="Only open findings (new and in progress).")
    ] = False,
    sort: Annotated[
        Literal["newest", "worst"],
        Query(description="newest: newest first. worst: most severe first, then newest."),
    ] = "newest",
    count: Count = False,
    limit: Limit = 50,
    cursor: Cursor = None,
) -> Page[FindingOut]:
    """Findings linked to an entity (or the entity it was merged into)."""
    if await session.get(Entity, entity_id) is None:
        raise HTTPException(404, "There is no entity with that ID.")
    entity_id = await canonical(session, entity_id)
    query = select(Finding).where(
        exists().where(
            FindingEntity.finding_id == Finding.id,
            FindingEntity.finding_time == Finding.time,
            FindingEntity.entity_id == entity_id,
        )
    )
    if open_only:
        query = query.where(Finding.status.in_(("new", "in_progress")))
    total = await count_of(session, query) if count else None
    # Other (99) is not worse than critical: it ranks with unknown.
    rank = case((Finding.severity_id == 99, 0), else_=Finding.severity_id)
    keys: list[Any] = [Finding.time, Finding.id]
    if sort == "worst":
        keys.insert(0, rank)
    after = decode(cursor, len(keys))
    if after:
        values: list[Any] = [datetime.fromisoformat(after[-2]), uuid.UUID(after[-1])]
        if sort == "worst":
            values.insert(0, int(after[0]))
        query = query.where(tuple_(*keys) < tuple_(*values))
    rows = list(
        (
            await session.scalars(query.order_by(*(key.desc() for key in keys)).limit(limit + 1))
        ).all()
    )
    more = len(rows) > limit
    rows = rows[:limit]
    links = await finding_links(session, rows)
    last = rows[-1] if rows else None
    next_cursor = None
    if more and last:
        position = [last.time.isoformat(), str(last.id)]
        if sort == "worst":
            position.insert(0, str(0 if last.severity_id == 99 else last.severity_id))
        next_cursor = encode(position)
    return Page(
        total=total,
        items=[finding_out(f, links[f.id]) for f in rows],
        next_cursor=next_cursor,
    )


async def _merge_out(session: AsyncSession, record: EntityMerge) -> MergeOut:
    names = dict(
        (
            await session.execute(
                select(Entity.id, Entity.display_name).where(
                    Entity.id.in_((record.survivor_id, record.merged_id))
                )
            )
        ).all()
    )
    return MergeOut(
        id=record.id,
        survivor_id=record.survivor_id,
        survivor_name=names.get(record.survivor_id),
        merged_id=record.merged_id,
        merged_name=names.get(record.merged_id),
        reason="manual" if record.reason == "manual" else "identifier",
        scheme=record.scheme,
        value=record.value,
        token_id=record.token_id,
        merged_at=record.merged_at,
        undone_at=record.undone_at,
    )


@router.get("/v1/entities/{entity_id}/merges")
async def list_merges(
    entity_id: uuid.UUID, principal: EntitiesRead, session: Session
) -> list[MergeOut]:
    """Merges this entity took part in, newest first, including undone ones (gap G9)."""
    if await session.get(Entity, entity_id) is None:
        raise HTTPException(404, "There is no entity with that ID.")
    records = (
        await session.scalars(
            select(EntityMerge)
            .where(or_(EntityMerge.survivor_id == entity_id, EntityMerge.merged_id == entity_id))
            .order_by(EntityMerge.merged_at.desc(), EntityMerge.id.desc())
            .limit(200)
        )
    ).all()
    return [await _merge_out(session, record) for record in records]


@router.post("/v1/entities/{entity_id}/merges", status_code=201)
async def merge_entities(
    entity_id: uuid.UUID, body: MergeRequest, principal: IncidentsWrite, session: Session
) -> MergeOut:
    """Merge another entity of the same kind into this one by hand. Recorded and reversible."""
    try:
        merge_id = await merge_by_hand(
            session, entity_id, body.other_id, token_id=principal.token_id
        )
    except LookupError as error:
        raise HTTPException(404, "There is no entity with that ID.") from error
    except MergeError as error:
        raise HTTPException(409, str(error)) from error
    await session.commit()
    record = await session.get(EntityMerge, merge_id)
    if record is None:  # pragma: no cover
        raise HTTPException(500, "The merge was not recorded.")
    return await _merge_out(session, record)


@router.post("/v1/entity-merges/{merge_id}/undo")
async def undo_merge(merge_id: uuid.UUID, principal: IncidentsWrite, session: Session) -> MergeOut:
    """Split a merged entity back out: what the merge moved goes back.

    Data that arrived after the merge stays with the survivor. If both held the
    same strong identifier, it stays with the survivor, and a source that still
    reports it will merge them again.
    """
    try:
        record = await undo(session, merge_id)
    except LookupError as error:
        raise HTTPException(404, "There is no merge with that ID.") from error
    except MergeError as error:
        raise HTTPException(409, str(error)) from error
    await session.commit()
    return await _merge_out(session, record)


SUGGESTION_LIMIT = 20


@router.get("/v1/entities/{entity_id}/merge-suggestions")
async def list_merge_suggestions(
    entity_id: uuid.UUID, principal: EntitiesRead, session: Session
) -> list[MergeSuggestion]:
    """Entities of the same kind that share a weak identifier with this one (gap G8).

    Weak identifiers never merge on their own (ADR 0004): a person decides. Dismissed
    pairs are not suggested again.
    """
    entity = await session.get(Entity, entity_id)
    if entity is None:
        raise HTTPException(404, "There is no entity with that ID.")
    entity_id = await canonical(session, entity_id)
    mine = (
        select(EntityIdentifier.scheme, EntityIdentifier.value)
        .where(EntityIdentifier.entity_id == entity_id, EntityIdentifier.strength == "weak")
        .subquery()
    )
    dismissed = select(MergeDismissal).where(
        or_(
            and_(MergeDismissal.entity_a == entity_id, MergeDismissal.entity_b == Entity.id),
            and_(MergeDismissal.entity_b == entity_id, MergeDismissal.entity_a == Entity.id),
        )
    )
    rows = (
        await session.execute(
            select(Entity.id, EntityIdentifier.scheme, EntityIdentifier.value)
            .join(EntityIdentifier, EntityIdentifier.entity_id == Entity.id)
            .join(
                mine,
                and_(
                    mine.c.scheme == EntityIdentifier.scheme, mine.c.value == EntityIdentifier.value
                ),
            )
            .where(
                Entity.id != entity_id,
                Entity.kind == entity.kind,
                Entity.merged_into.is_(None),
                EntityIdentifier.strength == "weak",
                ~dismissed.exists(),
            )
            .order_by(Entity.last_seen.desc(), Entity.id, EntityIdentifier.scheme)
        )
    ).all()
    shared: dict[uuid.UUID, list[IdentifierOut]] = {}
    for other_id, scheme, value in rows:
        if other_id not in shared and len(shared) == SUGGESTION_LIMIT:
            continue
        shared.setdefault(other_id, []).append(
            IdentifierOut.model_validate({"scheme": scheme, "value": value, "strength": "weak"})
        )
    summaries = await entity_summaries(session, shared)
    return [
        MergeSuggestion(entity=summaries[other_id], shared=identifiers)
        for other_id, identifiers in shared.items()
    ]


@router.post("/v1/entities/{entity_id}/merge-suggestions/{other_id}/dismiss", status_code=204)
async def dismiss_merge_suggestion(
    entity_id: uuid.UUID, other_id: uuid.UUID, principal: IncidentsWrite, session: Session
) -> Response:
    """Say these two are not the same thing: the suggestion stops appearing for both."""
    first, second = await canonical(session, entity_id), await canonical(session, other_id)
    found = await session.scalar(
        select(func.count()).select_from(Entity).where(Entity.id.in_((first, second)))
    )
    if found != 2 or first == second:
        raise HTTPException(404, "There is no pair of distinct entities with those IDs.")
    a, b = sorted((first, second))
    await session.execute(
        pg_insert(MergeDismissal)
        .values(entity_a=a, entity_b=b, token_id=principal.token_id)
        .on_conflict_do_nothing()
    )
    await session.commit()
    return Response(status_code=204)
