# SPDX-License-Identifier: AGPL-3.0-or-later
"""Read the audit log (ADR 0005)."""

import uuid

from fastapi import APIRouter
from pydantic import AwareDatetime
from sqlalchemy import select

from lykoi.api.db import Session
from lykoi.api.pagination import decode, encode
from lykoi.api.routes.common import AuditRead, Cursor, Limit
from lykoi.api.schemas import AuditOut, Page
from lykoi.core.db.models import AuditEntry

router = APIRouter(tags=["audit"])


@router.get("/v1/audit")
async def list_audit(
    principal: AuditRead,
    session: Session,
    token_id: uuid.UUID | None = None,
    since: AwareDatetime | None = None,
    until: AwareDatetime | None = None,
    limit: Limit = 50,
    cursor: Cursor = None,
) -> Page[AuditOut]:
    """API calls, newest first."""
    query = select(AuditEntry)
    if token_id is not None:
        query = query.where(AuditEntry.token_id == token_id)
    if since is not None:
        query = query.where(AuditEntry.at >= since)
    if until is not None:
        query = query.where(AuditEntry.at < until)
    after = decode(cursor, 1)
    if after:
        query = query.where(AuditEntry.id < int(after[0]))
    rows = list(
        (await session.scalars(query.order_by(AuditEntry.id.desc()).limit(limit + 1))).all()
    )
    more = len(rows) > limit
    rows = rows[:limit]
    return Page(
        items=[
            AuditOut.model_validate(
                {
                    "id": e.id,
                    "at": e.at,
                    "token_id": e.token_id,
                    "method": e.method,
                    "route": e.route,
                    "resource_id": e.resource_id,
                    "status": e.status,
                    "outcome": e.outcome,
                    "client_ip": str(e.client_ip) if e.client_ip else None,
                }
            )
            for e in rows
        ],
        next_cursor=encode([rows[-1].id]) if more else None,
    )
