# SPDX-License-Identifier: AGPL-3.0-or-later
"""Findings: normalised OCSF records from every source."""

import uuid
from datetime import datetime
from typing import Annotated, Literal

from fastapi import APIRouter, HTTPException, Query
from pydantic import AwareDatetime
from sqlalchemy import and_, exists, or_, select

from lykoi.api.db import Session
from lykoi.api.pagination import decode, encode
from lykoi.api.queries import finding_detail, finding_entity_ids, finding_out
from lykoi.api.routes.common import Cursor, FindingsRead, Limit
from lykoi.api.schemas import SEVERITY_ID, FindingDetail, FindingOut, Page, Severity
from lykoi.core.db.models import Finding, FindingEntity
from lykoi.core.resolve import canonical

router = APIRouter(tags=["findings"])


@router.get("/v1/findings")
async def list_findings(
    principal: FindingsRead,
    session: Session,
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
    query = select(Finding)
    if severity:
        query = query.where(Finding.severity_id.in_([SEVERITY_ID[s] for s in severity]))
    if status is not None:
        query = query.where(Finding.status == status)
    if source_id is not None:
        query = query.where(Finding.source_id == source_id)
    if entity_id is not None:
        entity_id = await canonical(session, entity_id)
        query = query.where(
            exists().where(
                FindingEntity.finding_id == Finding.id,
                FindingEntity.finding_time == Finding.time,
                FindingEntity.entity_id == entity_id,
            )
        )
    if since is not None:
        query = query.where(Finding.time >= since)
    if until is not None:
        query = query.where(Finding.time < until)
    after = decode(cursor, 2)
    if after:
        time, last_id = datetime.fromisoformat(after[0]), uuid.UUID(after[1])
        query = query.where(
            or_(Finding.time < time, and_(Finding.time == time, Finding.id < last_id))
        )
    rows = list(
        (
            await session.scalars(
                query.order_by(Finding.time.desc(), Finding.id.desc()).limit(limit + 1)
            )
        ).all()
    )
    more = len(rows) > limit
    rows = rows[:limit]
    links = await finding_entity_ids(session, [f.id for f in rows])
    return Page(
        items=[finding_out(f, links[f.id]) for f in rows],
        next_cursor=encode([rows[-1].time.isoformat(), str(rows[-1].id)]) if more else None,
    )


@router.get("/v1/findings/{finding_id}")
async def get_finding(
    finding_id: uuid.UUID, principal: FindingsRead, session: Session
) -> FindingDetail:
    """One finding with its full OCSF record."""
    finding = await session.scalar(select(Finding).where(Finding.id == finding_id))
    if finding is None:
        raise HTTPException(404, "There is no finding with that ID.")
    links = await finding_entity_ids(session, [finding.id])
    return finding_detail(finding, links[finding.id])
