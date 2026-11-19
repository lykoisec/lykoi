# SPDX-License-Identifier: AGPL-3.0-or-later
"""Incidents: correlated findings across sources and domains."""

import uuid
from typing import Annotated, Literal

from fastapi import APIRouter, Query

from lykoi.api.problems import not_implemented
from lykoi.api.routes.common import Cursor, IncidentsRead, IncidentsWrite, Limit
from lykoi.api.schemas import IncidentDetail, IncidentOut, IncidentUpdate, Page, Severity

router = APIRouter(tags=["incidents"])


@router.get("/v1/incidents")
async def list_incidents(
    principal: IncidentsRead,
    status: Literal["open", "acknowledged", "resolved"] | None = None,
    severity: Annotated[list[Severity] | None, Query()] = None,
    limit: Limit = 50,
    cursor: Cursor = None,
) -> Page[IncidentOut]:
    """The incident queue, most severe and most recent first."""
    raise not_implemented()


@router.get("/v1/incidents/{incident_id}")
async def get_incident(incident_id: uuid.UUID, principal: IncidentsRead) -> IncidentDetail:
    """One incident with its explanation and findings."""
    raise not_implemented()


@router.patch("/v1/incidents/{incident_id}")
async def update_incident(
    incident_id: uuid.UUID, body: IncidentUpdate, principal: IncidentsWrite
) -> IncidentOut:
    """Acknowledge, resolve or reopen an incident."""
    raise not_implemented()
