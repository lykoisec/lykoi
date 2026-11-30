# SPDX-License-Identifier: AGPL-3.0-or-later
"""Run the rules, keep incidents up to date, resolve quiet ones, recompute risk (ADR 0010)."""

import uuid
from collections import defaultdict
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import and_, select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from lykoi.connectors.sdk.attack import BRUTE_FORCE, VALID_ACCOUNTS
from lykoi.core.correlation import paths, rules
from lykoi.core.correlation.evidence import Evidence, indicator_matches, with_techniques
from lykoi.core.correlation.rules import Condition, Match
from lykoi.core.db.models import Finding, Incident, IncidentEntity, IncidentFinding
from lykoi.core.risk import recompute

QUIET = timedelta(days=7)
# Rules about an attack: they close on its activity, whatever the host's open states.
ATTACKS = frozenset(
    rule.id
    for rule in (
        rules.ACCESS,
        rules.PERSISTENCE,
        rules.VULNERABLE,
        rules.EXPOSED,
        rules.KNOWN_THREAT,
    )
)


@dataclass
class CorrelationStats:
    opened: int = 0
    updated: int = 0
    resolved: int = 0

    def summary(self) -> str:
        return f"{self.opened} incidents opened, {self.updated} updated, {self.resolved} resolved"


def _bucket(moment: datetime) -> str:
    return moment.astimezone(UTC).strftime("%Y%m%dT%H")


def _iso(moment: datetime) -> str:
    return moment.astimezone(UTC).isoformat().replace("+00:00", "Z")


def _explanation(match: Match, extra_rules: list[rules.Rule]) -> dict[str, Any]:
    conditions = sorted(match.conditions, key=lambda c: c.evidence.finding_time)
    return {
        "rule": {
            "id": match.rule.id,
            "name": match.rule.name,
            "description": match.rule.description,
        },
        "also_matched": [{"id": r.id, "name": r.name} for r in extra_rules],
        "window": {"start": _iso(match.window_start), "end": _iso(match.window_end)},
        "conditions": [
            {
                "name": c.name,
                "matched": c.matched,
                "finding_id": str(c.evidence.finding_id),
                "time": _iso(c.evidence.finding_time),
                "title": c.evidence.title,
                "source": c.evidence.source,
            }
            for c in conditions
        ],
        "entities": [
            {"id": str(e.id), "kind": e.kind, "name": e.name, "role": e.role}
            for e in sorted(match.entities.values(), key=lambda e: (e.role, e.kind, str(e.id)))
        ],
        "path": [{"from": a, "relationship": r, "to": b} for a, r, b in match.path],
        "next_steps": list(match.rule.next_steps)
        + [s for r in extra_rules for s in r.next_steps if s not in match.rule.next_steps],
    }


async def _store(
    session: AsyncSession, key: str, match: Match, extra: list[rules.Rule], stats: CorrelationStats
) -> None:
    # The incident spans the attack: state evidence (a CVE found days ago) does not move it.
    events = [c.evidence.finding_time for c in match.conditions if not c.evidence.state]
    times = events or [c.evidence.finding_time for c in match.conditions] or [match.window_end]
    title = (
        f"{match.rule.name}: {match.host.name or 'an entity'}"
        if match.path
        else (f"{match.rule.name} on {match.host.name or 'a host'}")
    )
    existing = await session.scalar(select(Incident).where(Incident.dedup_key == key))
    if existing is None:
        incident = Incident(
            title=title,
            severity_id=match.rule.severity_id,
            rule_id=match.rule.id,
            dedup_key=key,
            explanation=_explanation(match, extra),
            first_seen=min(times),
            last_seen=max(times),
        )
        session.add(incident)
        await session.flush()
        stats.opened += 1
    else:
        incident = existing
        known = set(
            (
                await session.scalars(
                    select(IncidentFinding.finding_id).where(
                        IncidentFinding.incident_id == incident.id
                    )
                )
            ).all()
        )
        new = {c.evidence.finding_id for c in match.conditions} - known
        if not new and incident.rule_id == match.rule.id:
            return
        # What reopens a resolved incident is new activity: tries, a login, a change on
        # the host. A host's list of open CVEs changes as it is patched; that updates the
        # explanation, it does not undo a person's decision.
        activity = {c.evidence.finding_id for c in match.conditions if not c.evidence.state}
        incident.title = title
        incident.rule_id = match.rule.id
        incident.severity_id = max(incident.severity_id, match.rule.severity_id)
        incident.explanation = _explanation(match, extra)
        incident.last_seen = max(incident.last_seen, max(times))
        incident.updated_at = datetime.now(UTC)
        if incident.status == "resolved" and activity - known:
            incident.status, incident.resolved_at, incident.resolved_by = "open", None, None
        stats.updated += 1
    for condition in match.conditions:
        await session.execute(
            pg_insert(IncidentFinding)
            .values(
                incident_id=incident.id,
                finding_id=condition.evidence.finding_id,
                finding_time=condition.evidence.finding_time,
            )
            .on_conflict_do_nothing()
        )
    for entity_id in match.entities:
        await session.execute(
            pg_insert(IncidentEntity)
            .values(incident_id=incident.id, entity_id=entity_id)
            .on_conflict_do_nothing()
        )


def _merge(
    base: Match, extras: dict[rules.Rule, list[Condition]]
) -> tuple[Match, list[rules.Rule]]:
    """One incident per attack: the most severe matching rule leads, all evidence stays."""
    matched = [rule for rule, conditions in extras.items() if conditions]
    for conditions in extras.values():
        for condition in conditions:
            base.add(condition)
    if matched:
        lead = max(matched, key=lambda r: (r.severity_id, r.priority))
        others = [base.rule, *[r for r in matched if r is not lead]]
        base.rule = lead
        return base, others
    return base, []


async def _access(
    session: AsyncSession, since: datetime | None, stats: CorrelationStats
) -> set[str]:
    keys: set[str] = set()
    for login in await with_techniques(session, VALID_ACCOUNTS, start=since):
        base = await rules.access_after_brute_force(session, login)
        if base is None or base.actor is None:
            continue
        actor = base.actor
        match, extra = _merge(
            base,
            {
                rules.PERSISTENCE: await rules.persistence_after_access(session, base),
                rules.VULNERABLE: await rules.access_to_vulnerable_host(session, base),
                rules.KNOWN_THREAT: await rules.access_from_known_threat(session, base),
            },
        )
        key = await _access_key(session, match.host.id, actor.id, login.finding_time)
        keys.add(key.removeprefix("access:"))
        keys.add(f"{match.host.id}:{actor.id}:{_bucket(login.finding_time)}")
        await _store(session, key, match, extra, stats)
    return keys


async def _access_key(
    session: AsyncSession, host_id: uuid.UUID, actor_id: uuid.UUID, login: datetime
) -> str:
    """The incident a login continues: the same actor on the same host within the window,
    whatever its status, so logins at 14:43 and 15:01 are one break-in, not one per hour.
    Otherwise a new key, from the hour of the login."""
    prefix = f"access:{host_id}:{actor_id}:"
    existing = await session.scalar(
        select(Incident.dedup_key)
        .where(
            Incident.dedup_key.startswith(prefix, autoescape=True),
            Incident.last_seen >= login - rules.WINDOW,
            Incident.first_seen <= login + rules.WINDOW,
        )
        .order_by(Incident.last_seen.desc())
        .limit(1)
    )
    return existing or f"{prefix}{_bucket(login)}"


def _hours(start: datetime, end: datetime) -> list[str]:
    """Every hour bucket from start to end."""
    buckets, moment = [], start.replace(minute=0, second=0, microsecond=0)
    while moment <= end:
        buckets.append(_bucket(moment))
        moment += timedelta(hours=1)
    return buckets


def _bursts(attempts: list[Evidence]) -> list[list[Evidence]]:
    """Attempts that follow each other within the window, as one burst: an attack at
    16:53, 16:57 and 17:01 is one, whatever the clock says."""
    bursts: list[list[Evidence]] = []
    for attempt in sorted(attempts, key=lambda e: e.finding_time):
        if bursts and attempt.finding_time - bursts[-1][-1].finding_time <= rules.WINDOW:
            bursts[-1].append(attempt)
        else:
            bursts.append([attempt])
    return bursts


async def _burst_key(
    session: AsyncSession, host_id: uuid.UUID, actor_id: uuid.UUID, start: datetime
) -> tuple[str, bool]:
    """The open incident a burst continues, so a run that sees only its tail adds to it
    (and whether it does); otherwise a new key, from the hour the burst began."""
    prefix = f"brute-force:{host_id}:{actor_id}:"
    existing = await session.scalar(
        select(Incident.dedup_key)
        .where(
            Incident.dedup_key.startswith(prefix, autoescape=True),
            Incident.status.in_(("open", "acknowledged")),
            Incident.last_seen >= start - rules.WINDOW,
            Incident.first_seen <= start + rules.WINDOW,
        )
        .order_by(Incident.last_seen.desc())
        .limit(1)
    )
    return (existing, True) if existing else (f"{prefix}{_bucket(start)}", False)


async def _brute_force(
    session: AsyncSession, since: datetime | None, covered: set[str], stats: CorrelationStats
) -> None:
    attempts: dict[tuple[uuid.UUID, uuid.UUID], list[Evidence]] = defaultdict(list)
    roles = {}
    for attempt in await with_techniques(session, BRUTE_FORCE, start=since):
        hosts = attempt.with_role("affected", "host")
        actors = attempt.with_role("actor", "ip")
        if not hosts or not actors:
            continue
        pair = (hosts[0].id, actors[0].id)
        attempts[pair].append(attempt)
        roles[pair] = (hosts[0], actors[0])
    for pair, found in attempts.items():
        host_id, actor_id = pair
        host, actor = roles[pair]
        for tries in _bursts(found):
            start, end = tries[0].finding_time, tries[-1].finding_time
            # An access within the window after it tells this story, with these tries.
            if any(
                f"{host_id}:{actor_id}:{b}" in covered for b in _hours(start, end + rules.WINDOW)
            ):
                continue
            key, continuing = await _burst_key(session, host_id, actor_id, start)
            match = await rules.brute_force_on_exposed_service(
                session, host, actor, tries, continuing=continuing
            )
            if match is not None:
                await _store(session, key, match, [], stats)


async def _threat_logins(
    session: AsyncSession, since: datetime | None, covered: set[str], stats: CorrelationStats
) -> None:
    """A login from a listed address, with no brute force before it: its own incident."""
    for login in await with_techniques(session, VALID_ACCOUNTS, start=since):
        hosts, actors = login.with_role("affected", "host"), login.with_role("actor", "ip")
        if not hosts or not actors:
            continue
        host, actor = hosts[0], actors[0]
        anchor = f"{host.id}:{actor.id}:{_bucket(login.finding_time)}"
        if anchor in covered:
            continue  # the access incident already tells it, with the feed as evidence
        listed = await indicator_matches(session, actor.id)
        if not listed:
            continue
        match = rules.Match(
            rules.KNOWN_THREAT, "access", host, actor, login.finding_time, login.finding_time
        )
        match.add(Condition("Access", f"Successful login from {actor.name}", login))
        for found in listed:
            match.add(Condition("Known threat", f"{actor.name} is listed: {found.title}", found))
        await _store(session, f"threat-login:{anchor}", match, [], stats)


async def _paths(session: AsyncSession, now: datetime, stats: CorrelationStats) -> None:
    """Rules over the graph (ADR 0015): one incident per entity a path makes dangerous,
    resolved when the path no longer exists."""
    graph = await paths.Graph.read(session)
    current: set[str] = set()
    for rule, find in (
        (rules.EXPLOITED_EXPOSED, paths.exploited_and_exposed),
        (rules.ADMIN_WITHOUT_MFA, paths.admin_without_mfa),
        (rules.EXPOSED_ADMIN, paths.exposed_runs_as_admin),
    ):
        for found in await find(session, graph):
            times = [e.finding_time for e in found.evidence] or [now]
            match = rules.Match(rule, "path", found.subject, None, min(times), max(times))
            for evidence in found.evidence:
                match.add(Condition(rule.name, evidence.title, evidence))
            match.entities.update(found.entities)
            match.path = [(s.source, s.relationship, s.target) for s in found.path]
            current.add(found.key)
            await _store(session, found.key, match, [], stats)
    gone = await session.execute(
        update(Incident)
        .where(
            Incident.rule_id.in_([r.id for r in rules.PATH_RULES]),
            Incident.status.in_(("open", "acknowledged")),
            Incident.dedup_key.not_in(current) if current else Incident.dedup_key.is_not(None),
        )
        .values(
            status="resolved",
            resolved_at=now,
            resolved_by={"kind": "path", "detail": "The path no longer exists."},
            updated_at=now,
        )
    )
    stats.resolved += int(gone.rowcount)  # type: ignore[attr-defined]


async def _resolve_quiet(session: AsyncSession, now: datetime, stats: CorrelationStats) -> None:
    """Resolve incidents that saw no event for 7 days and whose state findings are resolved.

    For an attack (brute force, access, persistence), the states are context: the host's
    vulnerabilities or a feed listing the address. Some of those are never fixed, and the
    attack would stay open for ever: it closes on its activity alone, and says what is
    still open, which stays open as findings of its own."""
    open_incidents = (
        await session.execute(
            select(Incident.id, Incident.rule_id).where(
                Incident.status.in_(("open", "acknowledged"))
            )
        )
    ).all()
    for incident_id, rule_id in open_incidents:
        rows = (
            await session.execute(
                select(
                    Finding.state,
                    Finding.status,
                    Finding.time,
                    Finding.last_seen,
                    Finding.resolved_job_id,
                    Finding.source_id,
                    Finding.problem_key,
                )
                .join(
                    IncidentFinding,
                    and_(
                        IncidentFinding.finding_id == Finding.id,
                        IncidentFinding.finding_time == Finding.time,
                    ),
                )
                .where(IncidentFinding.incident_id == incident_id)
            )
        ).all()
        if not rows:
            continue
        states = [r for r in rows if r.state]
        events = [r for r in rows if not r.state]
        attack = rule_id in ATTACKS
        still_open = [r for r in states if r.status != "resolved"]
        if still_open and not attack:
            continue
        if events and max(r.last_seen for r in events) > now - QUIET:
            continue
        if attack and not events:
            continue  # an attack is its activity: without it there is nothing to judge
        resolved_by: dict[str, Any] = {"kind": "quiet", "days": QUIET.days}
        if attack and still_open:
            resolved_by["detail"] = _still_open(still_open)
        elif states:
            latest = max(states, key=lambda r: r.last_seen)
            resolved_by = {
                "kind": "source",
                "source_id": str(latest.source_id) if latest.source_id else None,
                "job_id": str(latest.resolved_job_id) if latest.resolved_job_id else None,
            }
        await session.execute(
            update(Incident)
            .where(Incident.id == incident_id)
            .values(status="resolved", resolved_at=now, resolved_by=resolved_by, updated_at=now)
        )
        stats.resolved += 1


def _still_open(states: Sequence[Any]) -> str:
    """What an attack pointed to that is still open when it closes, in words."""
    vulnerabilities = sum(1 for r in states if r.problem_key.startswith(("cve:", "advisory:")))
    parts = []
    if vulnerabilities:
        noun = "vulnerability" if vulnerabilities == 1 else "vulnerabilities"
        parts.append(f"{vulnerabilities} {noun} on the host")
    if len(states) > vulnerabilities:
        parts.append("the address on a threat feed")
    return f"Still open, as findings of their own: {'; '.join(parts)}."


async def correlate(
    session: AsyncSession, *, since: datetime | None = None, now: datetime | None = None
) -> CorrelationStats:
    """Run every rule over findings since ``since`` (all of them if None), then resolve quiet
    incidents and recompute every entity's risk. Commits."""
    now = now or datetime.now(UTC)
    stats = CorrelationStats()
    covered = await _access(session, since, stats)
    await _brute_force(session, since, covered, stats)
    await _threat_logins(session, since, covered, stats)
    await _paths(session, now, stats)
    await session.flush()
    await _resolve_quiet(session, now, stats)
    await recompute(session)
    await session.commit()
    return stats


__all__ = ["CorrelationStats", "correlate"]
