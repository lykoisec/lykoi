# SPDX-License-Identifier: AGPL-3.0-or-later
"""Entity resolution (ADR 0004, extended by ADR 0015).

A reference resolves to the entity that holds one of its strong
identifiers; how strong an identifier is depends on the entity's kind. With
none, a new entity is created. When its strong identifiers point to two or
more entities, they are the same thing seen twice and are merged into the
oldest, with a record in ``entity_merges``.

Weak identifiers never merge two identified entities. A few of them,
reference identifiers such as an image's ``name:tag``, may stand for an
entity: a reference with only those joins the entity that holds them, or
creates a placeholder, and the first reference with a strong identifier
adopts that placeholder. An adoption is a merge with reason ``adoption``, so
it can be undone like any other.
"""

import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import and_, case, delete, exists, func, insert, or_, select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from lykoi.connectors.sdk import EntityKind, EntityRef, Identifier
from lykoi.core.db.models import (
    Entity,
    EntityIdentifier,
    EntityMerge,
    EntitySource,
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


def _iso(moment: datetime) -> str:
    return moment.isoformat()


async def merge(
    session: AsyncSession,
    survivor: uuid.UUID,
    merged: uuid.UUID,
    *,
    reason: str,
    identifier: Identifier | None = None,
    token_id: uuid.UUID | None = None,
) -> uuid.UUID:
    """Fold ``merged`` into ``survivor``: identifiers, relationships, links and risk move over.

    Everything that moves or is dropped is written to the merge record, so
    :func:`undo` can put it back. Returns the merge record's ID.
    """
    journal: dict[str, list[Any]] = {
        "identifier_ids": [],
        "dropped_identifiers": [],
        "relationships": [],
        "dropped_relationships": [],
        "finding_links": [],
        "incident_links": [],
        "risk_ids": [],
    }

    # Identifiers the survivor already has are dropped; the rest move.
    survivor_keys = {
        (s, v)
        for s, v in await session.execute(
            select(EntityIdentifier.scheme, EntityIdentifier.value).where(
                EntityIdentifier.entity_id == survivor
            )
        )
    }
    for ident in (
        await session.scalars(select(EntityIdentifier).where(EntityIdentifier.entity_id == merged))
    ).all():
        if (ident.scheme, ident.value) in survivor_keys:
            journal["dropped_identifiers"].append(
                {
                    "scheme": ident.scheme,
                    "value": ident.value,
                    "strength": ident.strength,
                    "source_id": str(ident.source_id) if ident.source_id else None,
                    "first_seen": _iso(ident.first_seen),
                    "last_seen": _iso(ident.last_seen),
                }
            )
            await session.execute(delete(EntityIdentifier).where(EntityIdentifier.id == ident.id))
        else:
            journal["identifier_ids"].append(ident.id)
    if journal["identifier_ids"]:
        await session.execute(
            update(EntityIdentifier)
            .where(EntityIdentifier.id.in_(journal["identifier_ids"]))
            .values(entity_id=survivor)
        )

    # Relationships: repoint both ends, dropping duplicates and self-loops.
    for column in (Relationship.from_entity_id, Relationship.to_entity_id):
        other = (
            Relationship.to_entity_id
            if column is Relationship.from_entity_id
            else Relationship.from_entity_id
        )
        for rel in (await session.scalars(select(Relationship).where(column == merged))).all():
            other_id = getattr(rel, other.key)
            ends = {column.key: survivor, other.key: other_id}
            clash = await session.scalar(
                select(Relationship.id).where(
                    Relationship.kind == rel.kind,
                    Relationship.from_entity_id == ends["from_entity_id"],
                    Relationship.to_entity_id == ends["to_entity_id"],
                )
            )
            if clash is not None or other_id == survivor:
                journal["dropped_relationships"].append(
                    {
                        "kind": rel.kind,
                        "from_entity_id": str(rel.from_entity_id),
                        "to_entity_id": str(rel.to_entity_id),
                        "source_id": str(rel.source_id) if rel.source_id else None,
                        "first_seen": _iso(rel.first_seen),
                        "last_seen": _iso(rel.last_seen),
                    }
                )
                await session.execute(delete(Relationship).where(Relationship.id == rel.id))
            else:
                journal["relationships"].append({"id": str(rel.id), "end": column.key})
                await session.execute(
                    update(Relationship)
                    .where(Relationship.id == rel.id)
                    .values({column.key: survivor})
                )

    # Finding links, incident links and risk follow the entity.
    for finding_id, finding_time, role in await session.execute(
        select(FindingEntity.finding_id, FindingEntity.finding_time, FindingEntity.role).where(
            FindingEntity.entity_id == merged
        )
    ):
        added = await session.scalar(
            pg_insert(FindingEntity)
            .values(finding_id=finding_id, finding_time=finding_time, entity_id=survivor, role=role)
            .on_conflict_do_nothing()
            .returning(FindingEntity.finding_id)
        )
        journal["finding_links"].append(
            [str(finding_id), _iso(finding_time), role, added is not None]
        )
    await session.execute(delete(FindingEntity).where(FindingEntity.entity_id == merged))
    for (incident_id,) in await session.execute(
        select(IncidentEntity.incident_id).where(IncidentEntity.entity_id == merged)
    ):
        added = await session.scalar(
            pg_insert(IncidentEntity)
            .values(incident_id=incident_id, entity_id=survivor)
            .on_conflict_do_nothing()
            .returning(IncidentEntity.incident_id)
        )
        journal["incident_links"].append([str(incident_id), added is not None])
    await session.execute(delete(IncidentEntity).where(IncidentEntity.entity_id == merged))
    journal["risk_ids"] = list(
        (
            await session.scalars(
                update(RiskContribution)
                .where(RiskContribution.entity_id == merged)
                .values(entity_id=survivor)
                .returning(RiskContribution.id)
            )
        ).all()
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
    merge_id: uuid.UUID | None = await session.scalar(
        insert(EntityMerge)
        .values(
            survivor_id=survivor,
            merged_id=merged,
            reason=reason,
            scheme=identifier.scheme if identifier else None,
            value=identifier.value if identifier else None,
            token_id=token_id,
            moved=journal,
        )
        .returning(EntityMerge.id)
    )
    if merge_id is None:  # pragma: no cover - INSERT ... RETURNING always returns
        raise RuntimeError("merge record was not written")
    return merge_id


class MergeError(Exception):
    """A merge or undo that cannot be done, with a message for people."""


async def merge_by_hand(
    session: AsyncSession, survivor: uuid.UUID, other: uuid.UUID, *, token_id: uuid.UUID | None
) -> uuid.UUID:
    """An analyst says ``other`` is the same thing as ``survivor`` (ADR 0004)."""
    survivor, other = await canonical(session, survivor), await canonical(session, other)
    if survivor == other:
        raise MergeError("These are already the same entity.")
    rows = await session.execute(
        select(Entity.id, Entity.kind).where(Entity.id.in_((survivor, other)))
    )
    kinds: dict[uuid.UUID, str] = {entity_id: kind for entity_id, kind in rows}
    if survivor not in kinds:
        raise LookupError(survivor)
    if other not in kinds:
        raise MergeError("There is no entity with the other ID.")
    if kinds[survivor] != kinds[other]:
        raise MergeError(f"A {kinds[other]} cannot be merged into a {kinds[survivor]}.")
    return await merge(session, survivor, other, reason="manual", token_id=token_id)


async def undo(session: AsyncSession, merge_id: uuid.UUID) -> EntityMerge:
    """Split a merged entity back out, putting back what the merge moved.

    Data that arrived after the merge stays with the survivor. A strong
    identifier both entities shared stays with the survivor, so a source that
    still reports it on both will merge them again.
    """
    record = await session.get(EntityMerge, merge_id, with_for_update=True)
    if record is None:
        raise LookupError(merge_id)
    if record.undone_at is not None:
        raise MergeError("This merge has already been undone.")
    journal = record.moved
    if "finding_links" not in journal:
        raise MergeError(
            "This merge was recorded before Lykoi could undo merges, so it cannot be undone."
        )
    survivor, merged = record.survivor_id, record.merged_id
    if await session.scalar(select(Entity.merged_into).where(Entity.id == survivor)) is not None:
        raise MergeError("The surviving entity was merged again later. Undo that merge first.")
    if await session.scalar(select(Entity.merged_into).where(Entity.id == merged)) != survivor:
        raise MergeError("The merged entity has moved since. Undo the later merge first.")

    if journal["identifier_ids"]:
        await session.execute(
            update(EntityIdentifier)
            .where(
                EntityIdentifier.id.in_(journal["identifier_ids"]),
                EntityIdentifier.entity_id == survivor,
            )
            .values(entity_id=merged)
        )
    for ident in journal["dropped_identifiers"]:
        if ident["strength"] == "strong":
            continue  # a strong identifier names one entity: it stays with the survivor
        await session.execute(
            pg_insert(EntityIdentifier)
            .values(
                entity_id=merged,
                scheme=ident["scheme"],
                value=ident["value"],
                strength=ident["strength"],
                source_id=ident["source_id"],
                first_seen=datetime.fromisoformat(ident["first_seen"]),
                last_seen=datetime.fromisoformat(ident["last_seen"]),
            )
            .on_conflict_do_nothing()
        )

    for moved in journal["relationships"]:
        await session.execute(
            update(Relationship)
            .where(Relationship.id == uuid.UUID(moved["id"]))
            .values({moved["end"]: merged})
        )
    for rel in journal["dropped_relationships"]:
        await session.execute(
            pg_insert(Relationship)
            .values(
                kind=rel["kind"],
                from_entity_id=uuid.UUID(rel["from_entity_id"]),
                to_entity_id=uuid.UUID(rel["to_entity_id"]),
                source_id=rel["source_id"],
                first_seen=datetime.fromisoformat(rel["first_seen"]),
                last_seen=datetime.fromisoformat(rel["last_seen"]),
            )
            .on_conflict_do_nothing()
        )

    for finding_id, finding_time, role, added in journal["finding_links"]:
        key = {
            "finding_id": uuid.UUID(finding_id),
            "finding_time": datetime.fromisoformat(finding_time),
            "role": role,
        }
        await session.execute(
            pg_insert(FindingEntity).values(**key, entity_id=merged).on_conflict_do_nothing()
        )
        if added:
            await session.execute(
                delete(FindingEntity).where(
                    FindingEntity.finding_id == key["finding_id"],
                    FindingEntity.finding_time == key["finding_time"],
                    FindingEntity.role == role,
                    FindingEntity.entity_id == survivor,
                )
            )
    for incident_id, added in journal["incident_links"]:
        await session.execute(
            pg_insert(IncidentEntity)
            .values(incident_id=uuid.UUID(incident_id), entity_id=merged)
            .on_conflict_do_nothing()
        )
        if added:
            await session.execute(
                delete(IncidentEntity).where(
                    IncidentEntity.incident_id == uuid.UUID(incident_id),
                    IncidentEntity.entity_id == survivor,
                )
            )
    if journal["risk_ids"]:
        await session.execute(
            update(RiskContribution)
            .where(RiskContribution.id.in_(journal["risk_ids"]))
            .values(entity_id=merged)
        )

    await session.execute(update(Entity).where(Entity.id == merged).values(merged_into=None))
    record.undone_at = datetime.now(UTC)
    await session.flush()
    return record


async def resolve(
    session: AsyncSession, ref: EntityRef, *, source_id: uuid.UUID | None, seen: datetime
) -> uuid.UUID:
    """The stored entity for a reference, created, merged or adopted as needed."""
    owners = await _owners(session, ref.strong_identifiers)
    if owners:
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
        await _seen(session, entity_id, ref, seen)
    elif not ref.strong_identifiers and (named := await _named(session, ref)) is not None:
        entity_id = named
        await _seen(session, entity_id, ref, seen)
    else:
        entity_id = await _create(session, ref, seen)
        if ref.strong_identifiers:
            for placeholder in await _placeholders(session, ref, entity_id):
                await merge(session, entity_id, placeholder, reason="adoption")

    for identifier in ref.identifiers:
        await session.execute(
            pg_insert(EntityIdentifier)
            .values(
                entity_id=entity_id,
                scheme=identifier.scheme,
                value=identifier.value,
                strength=ref.strength_of(identifier).value,
                source_id=source_id,
                first_seen=seen,
                last_seen=seen,
            )
            .on_conflict_do_update(
                index_elements=["entity_id", "scheme", "value"],
                set_={"last_seen": func.greatest(EntityIdentifier.last_seen, seen)},
            )
        )
    if source_id is not None:
        # Every source that names the entity, even by an identifier another gave first.
        await session.execute(
            pg_insert(EntitySource)
            .values(entity_id=entity_id, source_id=source_id, first_seen=seen, last_seen=seen)
            .on_conflict_do_update(
                index_elements=["entity_id", "source_id"],
                set_={"last_seen": func.greatest(EntitySource.last_seen, seen)},
            )
        )
    return entity_id


async def _create(session: AsyncSession, ref: EntityRef, seen: datetime) -> uuid.UUID:
    entity_id: uuid.UUID | None = await session.scalar(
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
    return entity_id


async def _seen(
    session: AsyncSession, entity_id: uuid.UUID, ref: EntityRef, seen: datetime
) -> None:
    values: dict[str, Any] = {
        "last_seen": func.greatest(Entity.last_seen, seen),
        "first_seen": func.least(Entity.first_seen, seen),
        # A generic cloud resource becomes what a source says it is (a role, a host):
        # sources mapped before ADR 0015, or by type, reported it as cloud_resource.
        "kind": case(
            (Entity.kind == EntityKind.CLOUD_RESOURCE.value, ref.kind.value),
            else_=Entity.kind,
        ),
    }
    if ref.display_name:
        if ref.display_name in {i.value for i in ref.identifiers}:
            # A name that is only an ID (Prowler names an instance by its ID) never
            # replaces a real one another source gave (web-prod-03 from Wazuh).
            values["display_name"] = func.coalesce(Entity.display_name, ref.display_name)
        else:
            values["display_name"] = ref.display_name
    if ref.attributes:
        values["attributes"] = Entity.attributes.op("||")(_clean(ref.attributes))
    await session.execute(update(Entity).where(Entity.id == entity_id).values(values))


def _holding(ref: EntityRef) -> Any:
    """Entities of the reference's kind that hold one of its reference identifiers."""
    return (
        select(EntityIdentifier.entity_id)
        .join(Entity, Entity.id == EntityIdentifier.entity_id)
        .where(
            Entity.kind == ref.kind.value,
            Entity.merged_into.is_(None),
            or_(
                *(
                    and_(EntityIdentifier.scheme == i.scheme, EntityIdentifier.value == i.value)
                    for i in ref.reference_identifiers
                )
            ),
        )
    )


async def _named(session: AsyncSession, ref: EntityRef) -> uuid.UUID | None:
    """The entity a reference by name stands for: the most recently seen one that holds
    the name (a tag that moved points at its newest image), if any."""
    if not ref.reference_identifiers:
        return None
    return await session.scalar(
        select(Entity.id)
        .where(Entity.id.in_(_holding(ref)))
        .order_by(Entity.last_seen.desc(), Entity.id)
        .limit(1)
    )


async def _placeholders(
    session: AsyncSession, ref: EntityRef, entity_id: uuid.UUID
) -> list[uuid.UUID]:
    """Placeholders this identified reference adopts: entities of its kind that hold one
    of its names and no strong identifier at all."""
    if not ref.reference_identifiers:
        return []
    rows = await session.scalars(
        select(Entity.id)
        .where(
            Entity.id.in_(_holding(ref)),
            Entity.id != entity_id,
            ~exists().where(
                EntityIdentifier.entity_id == Entity.id, EntityIdentifier.strength == "strong"
            ),
        )
        .order_by(Entity.first_seen, Entity.id)
    )
    return list(rows)


def _clean(attributes: dict[str, Any]) -> dict[str, Any]:
    """Drop empty attributes so they do not overwrite known values."""
    return {k: v for k, v in attributes.items() if v not in (None, "", [], {})}
