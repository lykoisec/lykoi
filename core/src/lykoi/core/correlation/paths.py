# SPDX-License-Identifier: AGPL-3.0-or-later
"""Rules over paths in the graph (ADR 0010, ADR 0015): states, not sequences of events.

They read relationships, the facts sources publish on entities (``mfa``,
``privileged``), and CISA KEV (ADR 0017); never a tool's check names. Each match is
an incident about one entity, with the path that makes it one. It resolves when the
path no longer exists, or when the findings it rests on are resolved.
"""

import uuid
from collections import defaultdict
from dataclasses import dataclass, field

from sqlalchemy import and_, select
from sqlalchemy.ext.asyncio import AsyncSession

from lykoi.core.correlation.evidence import EntityRole, Evidence, attach
from lykoi.core.db.models import (
    CveIntel,
    Entity,
    EntityIdentifier,
    Finding,
    FindingEntity,
    Relationship,
    Source,
)

OPEN = ("new", "in_progress")
RUNS = ("host", "workload", "service")


@dataclass(frozen=True)
class Step:
    source: str
    relationship: str
    target: str


@dataclass
class PathMatch:
    key: str
    subject: EntityRole
    path: list[Step]
    evidence: list[Evidence]
    entities: dict[uuid.UUID, EntityRole] = field(default_factory=dict)


class Graph:
    """The relationships and entity facts path rules need, read once per run."""

    def __init__(self) -> None:
        self.out: dict[uuid.UUID, list[tuple[str, uuid.UUID]]] = defaultdict(list)
        self.into: dict[uuid.UUID, list[tuple[str, uuid.UUID]]] = defaultdict(list)
        self.entities: dict[uuid.UUID, Entity] = {}
        self.global_ips: set[uuid.UUID] = set()

    @classmethod
    async def read(cls, session: AsyncSession) -> "Graph":
        graph = cls()
        for kind, source, target in await session.execute(
            select(Relationship.kind, Relationship.from_entity_id, Relationship.to_entity_id)
        ):
            graph.out[source].append((kind, target))
            graph.into[target].append((kind, source))
        for entity in await session.scalars(select(Entity).where(Entity.merged_into.is_(None))):
            graph.entities[entity.id] = entity
        graph.global_ips = set(
            await session.scalars(
                select(EntityIdentifier.entity_id).where(EntityIdentifier.scheme == "ip")
            )
        )
        return graph

    def role(self, entity_id: uuid.UUID, role: str) -> EntityRole:
        entity = self.entities.get(entity_id)
        return EntityRole(
            entity_id, entity.kind if entity else "", entity.display_name if entity else None, role
        )

    def name(self, entity_id: uuid.UUID) -> str:
        entity = self.entities.get(entity_id)
        return (entity.display_name if entity else None) or str(entity_id)

    def next(self, entity_id: uuid.UUID, kind: str) -> list[uuid.UUID]:
        return [t for k, t in self.out.get(entity_id, []) if k == kind and t in self.entities]

    def previous(self, entity_id: uuid.UUID, kind: str) -> list[uuid.UUID]:
        return [s for k, s in self.into.get(entity_id, []) if k == kind and s in self.entities]

    def exposure(self, target: uuid.UUID) -> tuple[list[Step], set[uuid.UUID]]:
        """How the internet reaches this entity, and the entities on the way: a global
        address it (or a service it exposes) has, the names that resolve to it, and what
        listens there as seen from outside (a service on that address, the web app it
        serves), where external scanners such as Nuclei report. No steps if nothing does."""
        steps: list[Step] = []
        on_the_way: set[uuid.UUID] = set()
        holders = [target, *self.next(target, "exposes")]
        for holder in holders:
            for ip in self.next(holder, "has_ip"):
                if ip not in self.global_ips:
                    continue
                for domain in self.previous(ip, "resolves_to"):
                    steps.append(Step(self.name(domain), "resolves to", self.name(ip)))
                    on_the_way.add(domain)
                for service in self.previous(ip, "has_ip"):
                    if service in holders or self.entities[service].kind != "service":
                        continue
                    for app in self.previous(service, "served_by"):
                        steps.append(Step(self.name(app), "served by", self.name(service)))
                        on_the_way.add(app)
                    steps.append(Step(self.name(service), "has IP", self.name(ip)))
                    on_the_way.add(service)
                steps.append(Step(self.name(holder), "has IP", self.name(ip)))
                on_the_way |= {holder, ip}
        for domain in self.previous(target, "resolves_to"):
            steps.insert(0, Step(self.name(domain), "resolves to", self.name(target)))
            on_the_way.add(domain)
        on_the_way.discard(target)
        return steps, on_the_way


def _cloud_posture(evidence: Evidence) -> bool:
    """A finding about how a cloud resource is set up: it names the cloud account too
    (Prowler's do), unlike a host's own alerts, vulnerabilities or checks."""
    return bool(evidence.with_role("affected", "cloud_account"))


def _merge(into: list[Evidence], items: list[Evidence]) -> None:
    seen = {e.finding_id for e in into}
    for item in items:
        if item.finding_id not in seen:
            into.append(item)
            seen.add(item.finding_id)


async def _open_findings(
    session: AsyncSession, entity_ids: list[uuid.UUID], *, cves: set[str] | None = None
) -> dict[uuid.UUID, list[Evidence]]:
    """Open findings on these entities (affected), by entity; only these CVEs if given."""
    if not entity_ids:
        return {}
    query = (
        select(Finding, Source.name, FindingEntity.entity_id)
        .outerjoin(Source, Source.id == Finding.source_id)
        .join(
            FindingEntity,
            and_(
                FindingEntity.finding_id == Finding.id,
                FindingEntity.finding_time == Finding.time,
                FindingEntity.role == "affected",
            ),
        )
        .where(FindingEntity.entity_id.in_(entity_ids), Finding.status.in_(OPEN))
    )
    if cves is not None:
        query = query.where(Finding.problem_key.in_([f"cve:{c}" for c in cves]))
    rows = (await session.execute(query.order_by(Finding.severity_id.desc(), Finding.time))).all()
    evidence = {e.finding_id: e for e in await attach(session, [(f, n) for f, n, _ in rows])}
    found: dict[uuid.UUID, list[Evidence]] = defaultdict(list)
    for finding, _, entity_id in rows:
        found[entity_id].append(evidence[finding.id])
    return found


async def exploited_and_exposed(session: AsyncSession, graph: Graph) -> list[PathMatch]:
    """A CVE in CISA KEV, open on something the internet reaches, in the image it runs,
    or on what answers for it from outside (a scanner saw it on its address or name)."""
    kev = set(await session.scalars(select(CveIntel.cve).where(CveIntel.kev.is_(True))))
    if not kev:
        return []
    exposed: dict[uuid.UUID, tuple[list[Step], set[uuid.UUID], list[uuid.UUID]]] = {}
    for target, entity in graph.entities.items():
        if entity.kind not in RUNS:
            continue
        steps, on_the_way = graph.exposure(target)
        if steps:
            exposed[target] = (steps, on_the_way, graph.next(target, "runs_image"))
    wanted = {i for t, (_, way, images) in exposed.items() for i in (t, *way, *images)}
    found = await _open_findings(session, sorted(wanted), cves=kev)
    matches: list[PathMatch] = []
    for target, (steps, on_the_way, images) in exposed.items():
        match = PathMatch(
            key=f"exposed-kev:{target}",
            subject=graph.role(target, "affected"),
            path=list(steps),
            evidence=[],
        )
        _merge(match.evidence, found.get(target, []))
        for image in images:
            if found.get(image):
                match.path.append(Step(graph.name(target), "runs image", graph.name(image)))
                match.entities[image] = graph.role(image, "affected")
                _merge(match.evidence, found[image])
        for entity_id in sorted(on_the_way):
            _merge(match.evidence, found.get(entity_id, []))
        if not match.evidence:
            continue
        match.entities[target] = match.subject
        for entity_id in on_the_way:
            match.entities.setdefault(entity_id, graph.role(entity_id, "target"))
        matches.append(match)
    return matches


def _privileged(graph: Graph, entity_id: uuid.UUID) -> list[uuid.UUID]:
    return [
        p
        for p in graph.next(entity_id, "has_policy")
        if (graph.entities[p].attributes or {}).get("privileged") is True
    ]


async def admin_without_mfa(session: AsyncSession, graph: Graph) -> list[PathMatch]:
    """An account that signs in without MFA reaches administrator rights: directly, through
    a group it is in, or through a role it can assume."""
    matches: list[PathMatch] = []
    for user_id, user in graph.entities.items():
        facts = user.attributes or {}
        if user.kind != "user" or facts.get("mfa") is not False or facts.get("console") is False:
            continue
        name = graph.name(user_id)
        routes: list[list[Step]] = []
        involved = {user_id}
        for policy in _privileged(graph, user_id):
            routes.append([Step(name, "has policy", graph.name(policy))])
            involved.add(policy)
        for relationship, word in (("member_of", "member of"), ("can_assume", "can assume")):
            for middle in graph.next(user_id, relationship):
                for policy in _privileged(graph, middle):
                    routes.append(
                        [
                            Step(name, word, graph.name(middle)),
                            Step(graph.name(middle), "has policy", graph.name(policy)),
                        ]
                    )
                    involved |= {middle, policy}
        if not routes:
            continue
        found = await _open_findings(session, sorted(involved))
        match = PathMatch(
            key=f"admin-without-mfa:{user_id}",
            subject=graph.role(user_id, "affected"),
            path=[step for route in routes for step in route],
            evidence=[e for items in found.values() for e in items][:20],
        )
        for entity_id in involved:
            match.entities[entity_id] = graph.role(
                entity_id, "affected" if entity_id == user_id else "target"
            )
        matches.append(match)
    return matches


async def exposed_runs_as_admin(session: AsyncSession, graph: Graph) -> list[PathMatch]:
    """Something the internet reaches runs as a role with administrator rights."""
    matches: list[PathMatch] = []
    for target, entity in graph.entities.items():
        if entity.kind not in RUNS:
            continue
        routes: list[list[Step]] = []
        involved: set[uuid.UUID] = set()
        for role in graph.next(target, "runs_as"):
            for policy in _privileged(graph, role):
                routes.append(
                    [
                        Step(graph.name(target), "runs as", graph.name(role)),
                        Step(graph.name(role), "has policy", graph.name(policy)),
                    ]
                )
                involved |= {role, policy}
        if not routes:
            continue
        exposure, on_the_way = graph.exposure(target)
        if not exposure:
            continue
        found = await _open_findings(session, [target, *sorted(involved | on_the_way)])
        # What exposes it (its cloud setup, what scanners saw from outside) and what makes
        # the role powerful; not everything else on the host.
        evidence = [e for e in found.get(target, []) if _cloud_posture(e)]
        for entity_id in sorted(on_the_way | involved):
            _merge(evidence, found.get(entity_id, []))
        match = PathMatch(
            key=f"exposed-admin:{target}",
            subject=graph.role(target, "affected"),
            path=exposure + [step for route in routes for step in route],
            evidence=evidence[:20],
        )
        match.entities[target] = match.subject
        for entity_id in involved | on_the_way:
            match.entities[entity_id] = graph.role(entity_id, "target")
        matches.append(match)
    return matches
