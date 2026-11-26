# SPDX-License-Identifier: AGPL-3.0-or-later
"""Findings: normalised OCSF records from every source."""

import uuid
from datetime import datetime
from typing import Annotated, Any, Literal

from fastapi import APIRouter, HTTPException, Query
from pydantic import AwareDatetime
from sqlalchemy import and_, exists, func, or_, select, true

from lykoi.api.db import Session
from lykoi.api.external import finding_external_links
from lykoi.api.groups import (
    ORDER,
    RANK_SEVERITY,
    SEVERITY_RANK,
    GroupFilters,
    build,
    grouped,
    page_condition,
)
from lykoi.api.pagination import count_of, decode, encode
from lykoi.api.queries import finding_detail, finding_links, finding_out
from lykoi.api.routes.common import Count, Cursor, FindingsRead, Limit
from lykoi.api.schemas import (
    SEVERITY_ID,
    FindingDetail,
    FindingGroupDetail,
    FindingGroupPage,
    FindingOut,
    FindingStatus,
    Page,
    Severity,
)
from lykoi.connectors.sdk import EntityKind
from lykoi.core.db.models import Finding, FindingEntity
from lykoi.core.resolve import canonical

router = APIRouter(tags=["findings"])


@router.get("/v1/findings")
async def list_findings(
    principal: FindingsRead,
    session: Session,
    severity: Annotated[list[Severity] | None, Query()] = None,
    status: FindingStatus | None = None,
    source_id: uuid.UUID | None = None,
    entity_id: uuid.UUID | None = None,
    problem_key: Annotated[
        str | None, Query(max_length=500, description="Only findings of this problem.")
    ] = None,
    since: AwareDatetime | None = None,
    until: AwareDatetime | None = None,
    count: Count = False,
    limit: Limit = 50,
    cursor: Cursor = None,
) -> Page[FindingOut]:
    """List findings, newest first."""
    query = select(Finding)
    if problem_key is not None:
        query = query.where(Finding.problem_key == problem_key)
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
    total = await count_of(session, query) if count else None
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
    links = await finding_links(session, rows)
    return Page(
        total=total,
        items=[finding_out(f, links[f.id]) for f in rows],
        next_cursor=encode([rows[-1].time.isoformat(), str(rows[-1].id)]) if more else None,
    )


OPEN: list[FindingStatus] = ["new", "in_progress"]
ALL_STATUSES: list[str] = ["new", "in_progress", "suppressed", "resolved"]


# Declared before /v1/findings/{finding_id}, which would otherwise match "groups".
@router.get("/v1/findings/groups")
async def list_finding_groups(
    principal: FindingsRead,
    session: Session,
    status: Annotated[
        list[FindingStatus] | None,
        Query(description="Finding statuses to include. Default: open (new and in progress)."),
    ] = None,
    severity: Annotated[
        list[Severity] | None, Query(description="Worst severity of the problem.")
    ] = None,
    since: Annotated[
        AwareDatetime | None, Query(description="Only findings seen at or after this time.")
    ] = None,
    source_id: uuid.UUID | None = None,
    entity_kind: Annotated[
        EntityKind | None, Query(description="Only problems affecting an entity of this kind.")
    ] = None,
    kind: Literal["vulnerability", "check", "rule", "finding"] | None = None,
    q: Annotated[
        str | None, Query(max_length=200, description="Text in the title, CVE or rule ID.")
    ] = None,
    limit: Limit = 50,
    cursor: Cursor = None,
) -> FindingGroupPage:
    """Problems (a CVE, a check or a rule), worst first, then by most entities affected.

    Each problem counts the findings and entities that match the filters.
    """
    filters = GroupFilters(
        statuses=list(status or OPEN),
        since=since,
        source_id=source_id,
        entity_kind=entity_kind,
        kind=kind,
        q=q,
    )
    groups = grouped(filters)
    by_severity = (
        groups.c.rank.in_(sorted({SEVERITY_RANK[s] for s in severity})) if severity else true()
    )
    total = await session.scalar(select(func.count()).select_from(groups).where(by_severity))
    counts = {severity: 0 for severity in RANK_SEVERITY.values()}
    for rank, count in await session.execute(
        select(groups.c.rank, func.count()).group_by(groups.c.rank)
    ):
        counts[RANK_SEVERITY.get(rank, Severity.UNKNOWN)] += count

    query = select(groups).where(by_severity)
    after = decode(cursor, 3)
    if after:
        query = query.where(page_condition(groups, after))
    rows = list(
        (
            await session.execute(
                query.order_by(*(groups.c[name].desc() for name in ORDER)).limit(limit + 1)
            )
        ).all()
    )
    more = len(rows) > limit
    rows = rows[:limit]
    last = rows[-1] if rows else None
    return FindingGroupPage(
        items=await build(session, rows, filters),
        next_cursor=encode([last.rank, last.entities, last.key]) if more and last else None,
        total=total or 0,
        severity_counts=counts,
    )


def _text(value: Any) -> str | None:
    return str(value) if isinstance(value, str | int | float) and str(value).strip() else None


@router.get("/v1/findings/groups/{key:path}")
async def get_finding_group(
    key: str, principal: FindingsRead, session: Session
) -> FindingGroupDetail:
    """One problem across every status, with the source's description and remediation.

    List its findings with `GET /v1/findings?problem_key=…`.
    """
    filters = GroupFilters(statuses=ALL_STATUSES, key=key)
    groups = grouped(filters)
    row = (await session.execute(select(groups))).first()
    if row is None:
        raise HTTPException(404, "There is no problem with that key.")
    (group,) = await build(session, [row], filters)
    ocsf: dict[str, Any] = (
        await session.scalar(
            select(Finding.ocsf)
            .where(Finding.problem_key == key)
            .order_by(Finding.last_seen.desc())
            .limit(1)
        )
    ) or {}
    info = ocsf.get("finding_info") or {}
    vulnerabilities = ocsf.get("vulnerabilities") or [{}]
    vulnerability = vulnerabilities[0] if isinstance(vulnerabilities[0], dict) else {}
    references = [
        text for text in (_text(r) for r in vulnerability.get("references") or []) if text
    ][:20]
    return FindingGroupDetail(
        **group.model_dump(),
        description=_text(info.get("desc")) or _text(vulnerability.get("desc")),
        remediation=_text((ocsf.get("remediation") or {}).get("desc")),
        references=references,
    )


@router.get("/v1/findings/{finding_id}")
async def get_finding(
    finding_id: uuid.UUID, principal: FindingsRead, session: Session
) -> FindingDetail:
    """One finding with its full OCSF record."""
    finding = await session.scalar(select(Finding).where(Finding.id == finding_id))
    if finding is None:
        raise HTTPException(404, "There is no finding with that ID.")
    links = await finding_links(session, [finding])
    detail = finding_detail(finding, links[finding.id])
    detail.external_links = await finding_external_links(
        session, finding.source_id, detail.entity_ids
    )
    return detail
