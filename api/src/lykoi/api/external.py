# SPDX-License-Identifier: AGPL-3.0-or-later
"""Links to the tools themselves ("See in Wazuh"), from the sources that named an entity.

A connector builds them from its source's settings and the entity's identifiers
(ADR 0020). Lykoi links out to the tool and never embeds it. A source whose
settings no longer validate, or whose connector is gone, simply gives no link.
"""

import uuid
from collections.abc import Iterable

from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from lykoi.api.queries import merged_family
from lykoi.api.schemas import ExternalLinkOut
from lykoi.connectors.sdk import Identifier
from lykoi.core import connectors
from lykoi.core.db.models import EntityIdentifier, EntitySource, Source


async def _identifiers(session: AsyncSession, entity_ids: list[uuid.UUID]) -> list[Identifier]:
    family = merged_family(entity_ids)
    rows = await session.execute(
        select(EntityIdentifier.scheme, EntityIdentifier.value).where(
            EntityIdentifier.entity_id.in_(select(family.c.member))
        )
    )
    found = []
    for scheme, value in rows:
        try:
            found.append(Identifier.model_validate({"scheme": scheme, "value": value}))
        except ValidationError:
            continue
    return found


def _links(source: Source, identifiers: list[Identifier]) -> list[ExternalLinkOut]:
    cls = connectors.get(source.connector)
    if cls is None:
        return []
    try:
        config = cls.config_model.model_validate(source.config)
        return [
            ExternalLinkOut(label=link.label, url=str(link.url), source_name=source.name)
            for link in cls.links(config, identifiers)
        ]
    except (ValidationError, ValueError):
        return []


async def entity_links(session: AsyncSession, entity_id: uuid.UUID) -> list[ExternalLinkOut]:
    """Links from every source that named the entity, or an entity merged into it."""
    family = merged_family([entity_id])
    sources = (
        await session.scalars(
            select(Source)
            .where(
                Source.id.in_(
                    select(EntitySource.source_id).where(
                        EntitySource.entity_id.in_(select(family.c.member))
                    )
                )
            )
            .order_by(Source.name)
        )
    ).all()
    if not sources:
        return []
    identifiers = await _identifiers(session, [entity_id])
    return [link for source in sources for link in _links(source, identifiers)]


async def finding_external_links(
    session: AsyncSession, source_id: uuid.UUID | None, entity_ids: Iterable[uuid.UUID]
) -> list[ExternalLinkOut]:
    """Links from the finding's own source, about the entities it is on."""
    entity_ids = list(entity_ids)
    if source_id is None or not entity_ids:
        return []
    source = await session.get(Source, source_id)
    if source is None:
        return []
    return _links(source, await _identifiers(session, entity_ids))
