# SPDX-License-Identifier: AGPL-3.0-or-later
"""Entity resolution (ADR 0004).

A reference resolves to the entity that holds one of its strong
identifiers. With none, a new entity is created. When its strong
identifiers point to two or more entities, they are the same thing seen
twice and are merged into the oldest, with a record in ``entity_merges``.
Weak identifiers are stored but never decide anything.
"""

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import and_, delete, func, insert, or_, select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from lykoi.connectors.sdk import EntityRef, Identifier
from lykoi.core.db.models import (
    Entity,
    EntityIdentifier,
    EntityMerge,
    FindingEntity,
    IncidentEntity,
    Relationship,
    RiskContribution,
)


async def canonical(session: AsyncSession, entity_id: uuid.UUID) -> uuid.UUID:
    """Follow ``merged_into`` to the surviving entity."""
    seen = {entity_id}
    while True:
        target = await session.scalar(select(Entity.merged_into).where(Entity.id == entity_id))
        if target is None or target in seen:
            return entity_id
        seen.add(target)
        entity_id = target


async def _owners(
    session: AsyncSession, identifiers: tuple[Identifier, ...]
) -> dict[uuid.UUID, Identifier]:
    """Entities (canonical) that hold any of these strong identifiers, with the one that matched."""
    if not identifiers:
        return {}
    rows = await session.execute(
        select(EntityIdentifier.entity_id, EntityIdentifier.scheme, EntityIdentifier.value).where(
            EntityIdentifier.strength == "strong",
            or_(
                *(
                    and_(EntityIdentifier.scheme == i.scheme, EntityIdentifier.value == i.value)
                    for i in identifiers
                )
            ),
        )
    )
    owners: dict[uuid.UUID, Identifier] = {}
    for entity_id, scheme, value in rows:
        owners.setdefault(
            await canonical(session, entity_id),
            Identifier.model_validate({"scheme": scheme, "value": value}),
        )
    return owners


async def merge(
    session: AsyncSession,
    survivor: uuid.UUID,
    merged: uuid.UUID,
    *,
    reason: str,
    identifier: Identifier | None = None,
    token_id: uuid.UUID | None = None,
) -> None:
    """Fold ``merged`` into ``survivor``: identifiers, relationships, links and risk move over."""
    # Identifiers the survivor already has are dropped; the rest move and are recorded.
    survivor_keys = {
        (s, v)
        for s, v in await session.execute(
            select(EntityIdentifier.scheme, EntityIdentifier.value).where(
                EntityIdentifier.entity_id == survivor
            )
        )
    }
    moved: list[int] = []
    for ident_id, scheme, value in await session.execute(
        select(EntityIdentifier.id, EntityIdentifier.scheme, EntityIdentifier.value).where(
            EntityIdentifier.entity_id == merged
        )
    ):
        if (scheme, value) in survivor_keys:
            await session.execute(delete(EntityIdentifier).where(EntityIdentifier.id == ident_id))
        else:
            moved.append(ident_id)
    if moved:
        await session.execute(
            update(EntityIdentifier)
            .where(EntityIdentifier.id.in_(moved))
            .values(entity_id=survivor)
        )

    # Relationships: repoint both ends, dropping duplicates and self-loops.
    for column in (Relationship.from_entity_id, Relationship.to_entity_id):
        other = (
            Relationship.to_entity_id
            if column is Relationship.from_entity_id
            else Relationship.from_entity_id
        )
        for rel_id, kind, other_id in await session.execute(
            select(Relationship.id, Relationship.kind, other).where(column == merged)
        ):
            ends = {column.key: survivor, other.key: other_id}
            clash = await session.scalar(
                select(Relationship.id).where(
                    Relationship.kind == kind,
                    Relationship.from_entity_id == ends["from_entity_id"],
                    Relationship.to_entity_id == ends["to_entity_id"],
                )
            )
            if clash is not None or other_id == survivor:
                await session.execute(delete(Relationship).where(Relationship.id == rel_id))
            else:
                await session.execute(
                    update(Relationship)
                    .where(Relationship.id == rel_id)
                    .values({column.key: survivor})
                )

    # Finding links, incident links and risk follow the entity.
    for finding_id, finding_time, role in await session.execute(
        select(FindingEntity.finding_id, FindingEntity.finding_time, FindingEntity.role).where(
            FindingEntity.entity_id == merged
        )
    ):
        await session.execute(
            pg_insert(FindingEntity)
            .values(finding_id=finding_id, finding_time=finding_time, entity_id=survivor, role=role)
            .on_conflict_do_nothing()
        )
    await session.execute(delete(FindingEntity).where(FindingEntity.entity_id == merged))
    for (incident_id,) in await session.execute(
        select(IncidentEntity.incident_id).where(IncidentEntity.entity_id == merged)
    ):
        await session.execute(
            pg_insert(IncidentEntity)
            .values(incident_id=incident_id, entity_id=survivor)
            .on_conflict_do_nothing()
        )
    await session.execute(delete(IncidentEntity).where(IncidentEntity.entity_id == merged))
    await session.execute(
        update(RiskContribution)
        .where(RiskContribution.entity_id == merged)
        .values(entity_id=survivor)
    )

    seen = (
        await session.execute(
            select(Entity.first_seen, Entity.last_seen).where(Entity.id == merged)
        )
    ).one()
    await session.execute(
        update(Entity)
        .where(Entity.id == survivor)
        .values(
            first_seen=func.least(Entity.first_seen, seen[0]),
            last_seen=func.greatest(Entity.last_seen, seen[1]),
        )
    )
    await session.execute(update(Entity).where(Entity.id == merged).values(merged_into=survivor))
    await session.execute(
        insert(EntityMerge).values(
            survivor_id=survivor,
            merged_id=merged,
            reason=reason,
            scheme=identifier.scheme if identifier else None,
            value=identifier.value if identifier else None,
            token_id=token_id,
            moved={"identifier_ids": moved},
        )
    )


async def resolve(
    session: AsyncSession, ref: EntityRef, *, source_id: uuid.UUID | None, seen: datetime
) -> uuid.UUID:
    """The stored entity for a reference, created or merged as needed."""
    owners = await _owners(session, ref.strong_identifiers)
    if not owners:
        entity_id = await session.scalar(
            insert(Entity)
            .values(
                kind=ref.kind.value,
                display_name=ref.display_name,
                attributes=_clean(ref.attributes),
                first_seen=seen,
                last_seen=seen,
            )
            .returning(Entity.id)
        )
        if entity_id is None:
            raise RuntimeError("entity insert returned no id")
    else:
        ordered = (
            (
                await session.execute(
                    select(Entity.id)
                    .where(Entity.id.in_(owners))
                    .order_by(Entity.first_seen, Entity.created_at, Entity.id)
                )
            )
            .scalars()
            .all()
        )
        entity_id, others = ordered[0], ordered[1:]
        for other in others:
            await merge(session, entity_id, other, reason="identifier", identifier=owners[other])
        values: dict[str, Any] = {
            "last_seen": func.greatest(Entity.last_seen, seen),
            "first_seen": func.least(Entity.first_seen, seen),
        }
        if ref.display_name:
            values["display_name"] = ref.display_name
        if ref.attributes:
            values["attributes"] = Entity.attributes.op("||")(_clean(ref.attributes))
        await session.execute(update(Entity).where(Entity.id == entity_id).values(values))

    for identifier in ref.identifiers:
        await session.execute(
            pg_insert(EntityIdentifier)
            .values(
                entity_id=entity_id,
                scheme=identifier.scheme,
                value=identifier.value,
                strength=identifier.strength.value,
                source_id=source_id,
                first_seen=seen,
                last_seen=seen,
            )
            .on_conflict_do_update(
                index_elements=["entity_id", "scheme", "value"],
                set_={"last_seen": func.greatest(EntityIdentifier.last_seen, seen)},
            )
        )
    return entity_id


def _clean(attributes: dict[str, Any]) -> dict[str, Any]:
    """Drop empty attributes so they do not overwrite known values."""
    return {k: v for k, v in attributes.items() if v not in (None, "", [], {})}
