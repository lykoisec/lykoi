# SPDX-License-Identifier: AGPL-3.0-or-later
"""Read the audit log (ADR 0005)."""

import uuid

from fastapi import APIRouter
from pydantic import AwareDatetime

from lykoi.api.problems import not_implemented
from lykoi.api.routes.common import AuditRead, Cursor, Limit
from lykoi.api.schemas import AuditOut, Page

router = APIRouter(tags=["audit"])


@router.get("/v1/audit")
async def list_audit(
    principal: AuditRead,
    token_id: uuid.UUID | None = None,
    since: AwareDatetime | None = None,
    until: AwareDatetime | None = None,
    limit: Limit = 50,
    cursor: Cursor = None,
) -> Page[AuditOut]:
    """API calls, newest first."""
    raise not_implemented()
