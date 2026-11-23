# SPDX-License-Identifier: AGPL-3.0-or-later
"""Entity risk: 0 to 100, higher is worse, always the sum of explained contributions (ADR 0010).

The weights and caps below are product decisions. Change them here, and the
explanations change with them: every point stays traceable to a problem or incident.
"""

import re
import uuid
from collections import defaultdict
from dataclasses import dataclass
from decimal import Decimal
from typing import Any

from sqlalchemy import and_, case, delete, func, insert, select
from sqlalchemy.dialects.postgresql import aggregate_order_by
from sqlalchemy.ext.asyncio import AsyncSession

from lykoi.core.db.models import Entity, Finding, FindingEntity, Incident, RiskContribution

# Points for the worst open severity of one problem on one entity.
FINDING_POINTS = {5: 10.0, 6: 10.0, 4: 5.0, 3: 2.0, 2: 0.5}
# Points an open incident adds to each entity it affects.
INCIDENT_POINTS = {5: 30.0, 6: 30.0, 4: 20.0, 3: 10.0}
DOMAIN_CAP = {
    "vulnerability": 40.0,
    "endpoint": 40.0,
    "cloud": 40.0,
    "identity": 30.0,
    "network": 30.0,
    "threat_intel": 30.0,
}
MAX = 100.0
WORDS = {5: "Critical", 6: "Critical", 4: "High", 3: "Medium", 2: "Low"}


# A cloud IAM check (Prowler names them iam_* on AWS, Azure and GCP).
IAM_CHECK = re.compile(r"[a-z0-9_-]+:check:iam_")


def domain_of(problem_key: str, entity_kind: str) -> str:
    """Which part of the estate a problem is about."""
    if problem_key.startswith(("cve:", "advisory:")):
        return "vulnerability"
    if IAM_CHECK.match(problem_key):
        return "identity"  # who can do what in a cloud: users, roles, policies, root
    if entity_kind in ("cloud_account", "cloud_resource"):
        return "cloud"
    if entity_kind == "user":
        return "identity"
    if entity_kind == "ip":
        return "network"
    return "endpoint"


@dataclass
class _Line:
    entity_id: uuid.UUID
    domain: str
    points: float
    reason: str
    finding: tuple[uuid.UUID, Any] | None = None
    incident_id: uuid.UUID | None = None


def _cap(lines: list[_Line]) -> list[_Line]:
    """Apply the domain caps, then the overall cap, largest contributions first."""
    kept: list[_Line] = []
    used: dict[str, float] = defaultdict(float)
    total = 0.0
    for line in sorted(lines, key=lambda x: (x.incident_id is None, -x.points)):
        room = MAX - total
        if line.incident_id is None:
            room = min(room, DOMAIN_CAP[line.domain] - used[line.domain])
        points = min(line.points, room)
        if points <= 0:
            continue
        used[line.domain] += points if line.incident_id is None else 0
        total += points
        line.points = points
        kept.append(line)
    return kept


async def recompute(session: AsyncSession) -> int:
    """Replace every risk contribution from open findings and open incidents.

    Returns how many entities have risk. Does not commit.
    """
    rank = case((Finding.severity_id == 99, 0), else_=Finding.severity_id)
    rows = await session.execute(
        select(
            FindingEntity.entity_id,
            Entity.kind,
            Finding.problem_key,
            Finding.problem_title,
            func.max(rank),
            func.count(),
            func.array_agg(aggregate_order_by(Finding.id, Finding.time.desc()))[1],
            func.max(Finding.time),
        )
        .join(
            Finding,
            and_(
                Finding.id == FindingEntity.finding_id, Finding.time == FindingEntity.finding_time
            ),
        )
        .join(Entity, Entity.id == FindingEntity.entity_id)
        .where(
            FindingEntity.role == "affected",
            Entity.merged_into.is_(None),
            Finding.status.in_(("new", "in_progress")),
        )
        .group_by(FindingEntity.entity_id, Entity.kind, Finding.problem_key, Finding.problem_title)
    )
    lines: dict[uuid.UUID, list[_Line]] = defaultdict(list)
    for entity_id, kind, key, title, worst, count, finding_id, finding_time in rows:
        points = FINDING_POINTS.get(int(worst), 0.0)
        if not points:
            continue
        reason = f"{WORDS[int(worst)]}: {title}" + (f" ({count} findings)" if count > 1 else "")
        lines[entity_id].append(
            _Line(entity_id, domain_of(key, kind), points, reason[:500], (finding_id, finding_time))
        )

    incidents = await session.execute(
        select(Incident.id, Incident.title, Incident.severity_id, Incident.explanation).where(
            Incident.status.in_(("open", "acknowledged"))
        )
    )
    for incident_id, title, severity, explanation in incidents:
        points = INCIDENT_POINTS.get(int(severity), 0.0)
        for entity in (explanation or {}).get("entities", []):
            if points and entity.get("role") == "affected":
                entity_id = uuid.UUID(entity["id"])
                lines[entity_id].append(
                    _Line(
                        entity_id, "endpoint", points, f"Incident: {title}"[:500], None, incident_id
                    )
                )

    await session.execute(delete(RiskContribution))
    values = [
        {
            "entity_id": line.entity_id,
            "domain": line.domain,
            "points": Decimal(str(round(line.points, 2))),
            "reason": line.reason,
            "finding_id": line.finding[0] if line.finding else None,
            "finding_time": line.finding[1] if line.finding else None,
            "incident_id": line.incident_id,
        }
        for entity_lines in lines.values()
        for line in _cap(entity_lines)
    ]
    if values:
        await session.execute(insert(RiskContribution), values)
    return len(lines)
