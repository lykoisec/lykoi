# SPDX-License-Identifier: AGPL-3.0-or-later
"""Posture: how each security domain is doing, on the risk scale (ADR 0010)."""

from collections import defaultdict
from datetime import UTC, datetime

from fastapi import APIRouter
from sqlalchemy import and_, case, func, select
from sqlalchemy.dialects.postgresql import aggregate_order_by

from lykoi.api.db import Session
from lykoi.api.routes.common import PostureRead
from lykoi.api.schemas import SEVERITY_BY_ID, DomainPosture, PostureOut, Severity
from lykoi.core.db.models import (
    RISK_DOMAINS,
    Entity,
    Finding,
    FindingEntity,
    Incident,
    IntelIndicator,
    RiskContribution,
    Source,
)
from lykoi.core.risk import DOMAIN_CAP, domain_of

router = APIRouter(tags=["posture"])

TOP = 10


@router.get("/v1/posture")
async def get_posture(principal: PostureRead, session: Session) -> PostureOut:
    """Risk per domain (0 to 100, higher is worse), open findings per domain, and counts."""
    # Each entity's points per domain, from its stored contributions (incidents excluded).
    per_domain: dict[str, list[float]] = defaultdict(list)
    for domain, points in await session.execute(
        select(RiskContribution.domain, func.sum(RiskContribution.points))
        .where(RiskContribution.incident_id.is_(None))
        .group_by(RiskContribution.entity_id, RiskContribution.domain)
    ):
        per_domain[domain].append(float(points))
    totals = (
        select(func.sum(RiskContribution.points).label("risk"))
        .group_by(RiskContribution.entity_id)
        .subquery()
    )
    above = await session.scalar(select(func.count()).select_from(totals).where(totals.c.risk > 70))

    open_findings: dict[str, dict[Severity, int]] = defaultdict(lambda: defaultdict(int))
    rank = case((Finding.severity_id == 99, 0), else_=Finding.severity_id)
    # A finding counts once per domain, even when it affects several entities of
    # kinds in the same domain (a cloud account and one of its resources).
    per_finding = (
        select(
            Finding.problem_key.label("key"),
            rank.label("rank"),
            func.array_agg(aggregate_order_by(Entity.kind.distinct(), Entity.kind)).label("kinds"),
        )
        .join(
            FindingEntity,
            and_(
                FindingEntity.finding_id == Finding.id, FindingEntity.finding_time == Finding.time
            ),
        )
        .join(Entity, Entity.id == FindingEntity.entity_id)
        .where(FindingEntity.role == "affected", Finding.status.in_(("new", "in_progress")))
        .group_by(Finding.id, Finding.time, Finding.problem_key, rank)
        .subquery()
    )
    for key, severity, kinds, n in await session.execute(
        select(per_finding.c.key, per_finding.c.rank, per_finding.c.kinds, func.count()).group_by(
            per_finding.c.key, per_finding.c.rank, per_finding.c.kinds
        )
    ):
        word = SEVERITY_BY_ID.get(int(severity), Severity.UNKNOWN)
        for domain in {domain_of(key, kind) for kind in kinds}:
            open_findings[domain][word] += int(n)

    incidents: dict[Severity, int] = defaultdict(int)
    for severity, n in await session.execute(
        select(Incident.severity_id, func.count())
        .where(Incident.status.in_(("open", "acknowledged")))
        .group_by(Incident.severity_id)
    ):
        incidents[SEVERITY_BY_ID.get(int(severity), Severity.OTHER)] += int(n)

    # A feed with indicators covers threat intelligence even when nothing matches.
    feeds = await session.scalar(
        select(func.count())
        .select_from(IntelIndicator)
        .join(Source, Source.id == IntelIndicator.source_id)
        .where(Source.enabled.is_(True))
        .limit(1)
    )
    domains = []
    for domain in RISK_DOMAINS:
        worst = sorted(per_domain.get(domain, []), reverse=True)[:TOP]
        mean = sum(worst) / len(worst) if worst else 0.0
        domains.append(
            DomainPosture.model_validate(
                {
                    "domain": domain,
                    "score": round(min(100.0, 100.0 * mean / DOMAIN_CAP[domain]), 1),
                    "entities": len(per_domain.get(domain, [])),
                    "open_findings": dict(open_findings.get(domain, {})),
                    "covered": bool(
                        open_findings.get(domain)
                        or per_domain.get(domain)
                        or (domain == "threat_intel" and feeds)
                    ),
                }
            )
        )
    return PostureOut(
        computed_at=datetime.now(UTC),
        domains=domains,
        entities_above_70=int(above or 0),
        open_incidents=dict(incidents),
    )
