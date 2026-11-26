# SPDX-License-Identifier: AGPL-3.0-or-later
"""Incidents: correlated findings across sources and domains (ADR 0010)."""

import uuid
from collections import defaultdict
from datetime import UTC, datetime
from typing import Annotated, Any, Literal

from fastapi import APIRouter, HTTPException, Query
from sqlalchemy import and_, case, exists, func, literal, select, tuple_
from sqlalchemy.ext.asyncio import AsyncSession

from lykoi.api.db import Session
from lykoi.api.pagination import count_of, decode, encode
from lykoi.api.queries import finding_links, finding_out
from lykoi.api.routes.common import Count, Cursor, IncidentsRead, IncidentsWrite, Limit
from lykoi.api.schemas import (
    SEVERITY_BY_ID,
    SEVERITY_ID,
    FindingOut,
    IncidentDetail,
    IncidentOut,
    IncidentUpdate,
    Page,
    Severity,
)
from lykoi.core.correlation.rules import RULES
from lykoi.core.db.models import (
    Finding,
    Incident,
    IncidentEntity,
    IncidentFinding,
    Source,
)
from lykoi.core.intel import cve_facts
from lykoi.core.resolve import canonical
from lykoi.core.risk import recompute

router = APIRouter(tags=["incidents"])

RULE_NAMES = {rule.id: rule.name for rule in RULES}
Status = Literal["open", "acknowledged", "resolved"]


async def _summaries(session: AsyncSession, incidents: list[Incident]) -> list[IncidentOut]:
    ids = [i.id for i in incidents]
    counts: dict[uuid.UUID, int] = defaultdict(int)
    sources: dict[uuid.UUID, set[str]] = defaultdict(set)
    if ids:
        for incident_id, name, n in await session.execute(
            select(IncidentFinding.incident_id, Source.name, func.count())
            .join(
                Finding,
                and_(
                    Finding.id == IncidentFinding.finding_id,
                    Finding.time == IncidentFinding.finding_time,
                ),
            )
            .outerjoin(Source, Source.id == Finding.source_id)
            .where(IncidentFinding.incident_id.in_(ids))
            .group_by(IncidentFinding.incident_id, Source.name)
        ):
            counts[incident_id] += int(n)
            if name:
                sources[incident_id].add(name)
    return [_out(i, counts[i.id], sorted(sources[i.id])) for i in incidents]


def _out(incident: Incident, findings: int, sources: list[str]) -> IncidentOut:
    entities = (incident.explanation or {}).get("entities", [])
    return IncidentOut.model_validate(
        {
            "id": incident.id,
            "title": incident.title,
            "severity": SEVERITY_BY_ID.get(incident.severity_id, Severity.OTHER),
            "status": incident.status,
            "rule_id": incident.rule_id,
            "rule_name": RULE_NAMES.get(incident.rule_id, incident.rule_id),
            "first_seen": incident.first_seen,
            "last_seen": incident.last_seen,
            "findings": findings,
            "sources": sources,
            "entity_ids": [e["id"] for e in entities],
            "entities": entities,
        }
    )


@router.get("/v1/incidents")
async def list_incidents(
    principal: IncidentsRead,
    session: Session,
    status: Annotated[
        list[Status] | None,
        Query(description="Statuses to include. Default: open and acknowledged."),
    ] = None,
    severity: Annotated[list[Severity] | None, Query()] = None,
    entity_id: Annotated[
        uuid.UUID | None, Query(description="Only incidents involving this entity (gap G4).")
    ] = None,
    count: Count = False,
    limit: Limit = 50,
    cursor: Cursor = None,
) -> Page[IncidentOut]:
    """The incident queue: most severe first, then most recent."""
    statuses = status or ["open", "acknowledged"]
    rank = case((Incident.severity_id == 99, 0), else_=Incident.severity_id)
    query = select(Incident).where(Incident.status.in_(statuses))
    if severity:
        query = query.where(Incident.severity_id.in_([SEVERITY_ID[s] for s in severity]))
    if entity_id is not None:
        entity_id = await canonical(session, entity_id)
        query = query.where(
            exists().where(
                IncidentEntity.incident_id == Incident.id, IncidentEntity.entity_id == entity_id
            )
        )
    total = await count_of(session, query) if count else None
    after = decode(cursor, 3)
    if after:
        query = query.where(
            tuple_(rank, Incident.last_seen, Incident.id)
            < tuple_(
                literal(int(after[0])),
                literal(datetime.fromisoformat(after[1])),
                literal(uuid.UUID(after[2])),
            )
        )
    rows = list(
        (
            await session.scalars(
                query.order_by(rank.desc(), Incident.last_seen.desc(), Incident.id.desc()).limit(
                    limit + 1
                )
            )
        ).all()
    )
    more = len(rows) > limit
    rows = rows[:limit]
    last = rows[-1] if rows else None
    next_cursor = None
    if more and last is not None:
        last_rank = 0 if last.severity_id == 99 else last.severity_id
        next_cursor = encode([last_rank, last.last_seen.isoformat(), str(last.id)])
    return Page(total=total, items=await _summaries(session, rows), next_cursor=next_cursor)


def _explanation(
    raw: dict[str, Any], findings: dict[str, FindingOut], facts: dict[str, dict[str, Any]]
) -> dict[str, Any]:
    """The stored explanation, with each condition's severity and, for a CVE, what
    threat intelligence knows: what the portal ranks and summarises them by."""
    window = raw.get("window", {})
    conditions = []
    for condition in raw.get("conditions", []):
        finding = findings.get(str(condition.get("finding_id")))
        key = finding.problem_key if finding else ""
        conditions.append(
            {
                **condition,
                "severity": finding.severity if finding else None,
                "exploitation": facts.get(key[4:]) if key.startswith("cve:") else None,
            }
        )
    return {
        "rule": raw.get("rule", {}),
        "also_matched": [
            {"id": r["id"], "name": r["name"], "description": RULE_DESCRIPTIONS.get(r["id"], "")}
            for r in raw.get("also_matched", [])
        ],
        "window_start": window.get("start"),
        "window_end": window.get("end"),
        "conditions": conditions,
        "path": raw.get("path", []),
    }


RULE_DESCRIPTIONS = {rule.id: rule.description for rule in RULES}


async def _detail(session: AsyncSession, incident: Incident) -> IncidentDetail:
    (summary,) = await _summaries(session, [incident])
    findings = (
        await session.scalars(
            select(Finding)
            .join(
                IncidentFinding,
                and_(
                    IncidentFinding.finding_id == Finding.id,
                    IncidentFinding.finding_time == Finding.time,
                ),
            )
            .where(IncidentFinding.incident_id == incident.id)
            .order_by(Finding.time.desc())
        )
    ).all()
    links = await finding_links(session, findings)
    listed = [finding_out(f, links[f.id]) for f in findings]
    by_id = {str(f.id): f for f in listed}
    facts = await cve_facts(
        session, {f.problem_key[4:] for f in listed if f.problem_key.startswith("cve:")}
    )
    raw = incident.explanation or {}
    return IncidentDetail.model_validate(
        {
            **summary.model_dump(),
            "explanation": _explanation(raw, by_id, facts),
            "next_steps": raw.get("next_steps", []),
            "resolved_at": incident.resolved_at,
            "resolved_by": incident.resolved_by,
            "finding_list": listed,
        }
    )


async def _get(session: AsyncSession, incident_id: uuid.UUID) -> Incident:
    incident = await session.get(Incident, incident_id)
    if incident is None:
        raise HTTPException(404, "There is no incident with that ID.")
    return incident


@router.get("/v1/incidents/{incident_id}")
async def get_incident(
    incident_id: uuid.UUID, principal: IncidentsRead, session: Session
) -> IncidentDetail:
    """One incident: why Lykoi grouped it, its entities with roles, findings and next steps."""
    return await _detail(session, await _get(session, incident_id))


@router.patch("/v1/incidents/{incident_id}")
async def update_incident(
    incident_id: uuid.UUID, body: IncidentUpdate, principal: IncidentsWrite, session: Session
) -> IncidentDetail:
    """Acknowledge, resolve or reopen an incident. Entity risk follows at once."""
    incident = await _get(session, incident_id)
    now = datetime.now(UTC)
    incident.status = body.status
    incident.updated_at = now
    if body.status == "resolved":
        incident.resolved_at = now
        incident.resolved_by = {"kind": "token", "token_id": str(principal.token_id)}
    else:
        incident.resolved_at = None
        incident.resolved_by = None
    await session.flush()
    await recompute(session)
    await session.commit()
    return await _detail(session, incident)
