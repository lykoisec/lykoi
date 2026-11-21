# SPDX-License-Identifier: AGPL-3.0-or-later
"""Read the audit log (ADR 0005)."""

import uuid
from typing import Literal

from fastapi import APIRouter
from pydantic import AwareDatetime
from sqlalchemy import select

from lykoi.api.db import Session
from lykoi.api.pagination import count_of, decode, encode
from lykoi.api.routes.common import AuditRead, Count, Cursor, Limit
from lykoi.api.schemas import AuditOut, Page
from lykoi.core.db.models import ApiToken, AuditEntry

router = APIRouter(tags=["audit"])


@router.get("/v1/audit")
async def list_audit(
    principal: AuditRead,
    session: Session,
    token_id: uuid.UUID | None = None,
    outcome: Literal["allowed", "denied", "error"] | None = None,
    since: AwareDatetime | None = None,
    until: AwareDatetime | None = None,
    count: Count = False,
    limit: Limit = 50,
    cursor: Cursor = None,
) -> Page[AuditOut]:
    """API calls, newest first."""
    query = select(AuditEntry)
    if token_id is not None:
        query = query.where(AuditEntry.token_id == token_id)
    if outcome is not None:
        query = query.where(AuditEntry.outcome == outcome)
    if since is not None:
        query = query.where(AuditEntry.at >= since)
    if until is not None:
        query = query.where(AuditEntry.at < until)
    total = await count_of(session, query) if count else None
    after = decode(cursor, 1)
    if after:
        query = query.where(AuditEntry.id < int(after[0]))
    rows = list(
        (await session.scalars(query.order_by(AuditEntry.id.desc()).limit(limit + 1))).all()
    )
    token_ids = {e.token_id for e in rows if e.token_id is not None}
    names: dict[uuid.UUID, str] = {}
    if token_ids:
        named = await session.execute(
            select(ApiToken.id, ApiToken.name).where(ApiToken.id.in_(token_ids))
        )
        names = {token_id: name for token_id, name in named}
    more = len(rows) > limit
    rows = rows[:limit]
    return Page(
        total=total,
        items=[
            AuditOut.model_validate(
                {
                    "id": e.id,
                    "at": e.at,
                    "token_id": e.token_id,
                    "token_name": names.get(e.token_id) if e.token_id else None,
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
