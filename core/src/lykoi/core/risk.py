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
from lykoi.core.intel import cve_facts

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
    if ":rule:indicator:" in problem_key:
        return "threat_intel"  # a feed lists it as malicious (ADR 0017)
    if IAM_CHECK.match(problem_key):
        return "identity"  # who can do what in a cloud: users, roles, policies, root
    if entity_kind in ("cloud_account", "cloud_resource"):
        return "cloud"
    if entity_kind == "user":
        return "identity"
    if entity_kind == "ip":
        return "network"
    return "endpoint"


# EPSS at or above this counts as at least high (ADR 0017).
EPSS_HIGH = 0.5


def exploited(worst: int, fact: dict[str, Any] | None) -> tuple[int, str]:
    """A CVE's weight once the world's use of it is known: in CISA KEV it counts as
    critical, with an EPSS of 0.5 or more as at least high. Returns the rank and why."""
    if not fact:
        return worst, ""
    if fact.get("kev"):
        why = "exploited in the wild, CISA KEV"
        if fact.get("ransomware"):
            why += ", used in ransomware"
        return max(worst, 5), why
    epss = fact.get("epss")
    if epss is not None and epss >= EPSS_HIGH and worst < 4:
        return 4, f"EPSS {epss:.2f}: likely to be exploited"
    return worst, ""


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
    found = list(rows)
    facts = await cve_facts(session, [key[4:] for _, _, key, *_ in found if key.startswith("cve:")])
    for entity_id, kind, key, title, worst, count, finding_id, finding_time in found:
        worst, why = exploited(int(worst), facts.get(key[4:]) if key.startswith("cve:") else None)
        points = FINDING_POINTS.get(worst, 0.0)
        if not points:
            continue
        reason = (
            f"{WORDS[worst]}: {title}"
            + (f" ({why})" if why else "")
            + (f" ({count} findings)" if count > 1 else "")
        )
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
