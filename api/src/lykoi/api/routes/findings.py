# SPDX-License-Identifier: AGPL-3.0-or-later
"""Findings: normalised OCSF records from every source."""

import uuid
from typing import Annotated, Literal

from fastapi import APIRouter, Query
from pydantic import AwareDatetime

from lykoi.api.problems import not_implemented
from lykoi.api.routes.common import Cursor, FindingsRead, Limit
from lykoi.api.schemas import FindingDetail, FindingOut, Page, Severity

router = APIRouter(tags=["findings"])


@router.get("/v1/findings")
async def list_findings(
    principal: FindingsRead,
    severity: Annotated[list[Severity] | None, Query()] = None,
    status: Literal["new", "in_progress", "suppressed", "resolved"] | None = None,
    source_id: uuid.UUID | None = None,
    entity_id: uuid.UUID | None = None,
    since: AwareDatetime | None = None,
    until: AwareDatetime | None = None,
    limit: Limit = 50,
    cursor: Cursor = None,
) -> Page[FindingOut]:
    """List findings, newest first."""
    raise not_implemented()


@router.get("/v1/findings/{finding_id}")
async def get_finding(finding_id: uuid.UUID, principal: FindingsRead) -> FindingDetail:
    """One finding with its full OCSF record."""
    raise not_implemented()
