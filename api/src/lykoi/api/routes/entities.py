# SPDX-License-Identifier: AGPL-3.0-or-later
"""Entities: the unified inventory (ADR 0004)."""

import uuid
from typing import Annotated

from fastapi import APIRouter, Query

from lykoi.api.problems import not_implemented
from lykoi.api.routes.common import Cursor, EntitiesRead, FindingsRead, IncidentsWrite, Limit
from lykoi.api.schemas import EntityDetail, EntitySummary, FindingOut, MergeOut, MergeRequest, Page
from lykoi.connectors.sdk import EntityKind

router = APIRouter(tags=["entities"])


@router.get("/v1/entities")
async def list_entities(
    principal: EntitiesRead,
    kind: EntityKind | None = None,
    q: Annotated[
        str | None, Query(max_length=200, description="Search names and identifiers.")
    ] = None,
    min_risk: Annotated[float | None, Query(ge=0)] = None,
    source_id: uuid.UUID | None = None,
    limit: Limit = 50,
    cursor: Cursor = None,
) -> Page[EntitySummary]:
    """List entities, highest risk first."""
    raise not_implemented()


@router.get("/v1/entities/{entity_id}")
async def get_entity(entity_id: uuid.UUID, principal: EntitiesRead) -> EntityDetail:
    """One entity with its identifiers, one hop of relationships and its risk breakdown.

    A merged entity answers with its survivor.
    """
    raise not_implemented()


@router.get("/v1/entities/{entity_id}/findings")
async def list_entity_findings(
    entity_id: uuid.UUID, principal: FindingsRead, limit: Limit = 50, cursor: Cursor = None
) -> Page[FindingOut]:
    """Findings linked to an entity, newest first."""
    raise not_implemented()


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
