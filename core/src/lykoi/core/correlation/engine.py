# SPDX-License-Identifier: AGPL-3.0-or-later
"""Run the rules, keep incidents up to date, resolve quiet ones, recompute risk (ADR 0010)."""

import uuid
from collections import defaultdict
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import and_, select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from lykoi.core.correlation import rules
from lykoi.core.correlation.evidence import Evidence, with_techniques
from lykoi.core.correlation.rules import Condition, Match
from lykoi.core.db.models import Finding, Incident, IncidentEntity, IncidentFinding
from lykoi.core.risk import recompute

QUIET = timedelta(days=7)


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
        "next_steps": list(match.rule.next_steps)
        + [s for r in extra_rules for s in r.next_steps if s not in match.rule.next_steps],
    }


async def _store(
    session: AsyncSession, key: str, match: Match, extra: list[rules.Rule], stats: CorrelationStats
) -> None:
    # The incident spans the attack: state evidence (a CVE found days ago) does not move it.
    events = [c.evidence.finding_time for c in match.conditions if not c.evidence.state]
    times = events or [c.evidence.finding_time for c in match.conditions]
    title = f"{match.rule.name} on {match.host.name or 'a host'}"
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
        incident.title = title
        incident.rule_id = match.rule.id
        incident.severity_id = max(incident.severity_id, match.rule.severity_id)
        incident.explanation = _explanation(match, extra)
        incident.last_seen = max(incident.last_seen, max(times))
        incident.updated_at = datetime.now(UTC)
        if incident.status == "resolved" and new:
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
    for login in await with_techniques(session, rules.VALID_ACCOUNTS, start=since):
        base = await rules.access_after_brute_force(session, login)
        if base is None or base.actor is None:
            continue
        actor = base.actor
        match, extra = _merge(
            base,
            {
                rules.PERSISTENCE: await rules.persistence_after_access(session, base),
                rules.VULNERABLE: await rules.access_to_vulnerable_host(session, base),
            },
        )
        anchor = f"{match.host.id}:{actor.id}:{_bucket(login.finding_time)}"
        keys.add(anchor)
        key = f"access:{anchor}"
        await _store(session, key, match, extra, stats)
    return keys


async def _brute_force(
    session: AsyncSession, since: datetime | None, covered: set[str], stats: CorrelationStats
) -> None:
    groups: dict[tuple[uuid.UUID, uuid.UUID, str], list[Evidence]] = defaultdict(list)
    roles = {}
    for attempt in await with_techniques(session, rules.BRUTE_FORCE, start=since):
        hosts = attempt.with_role("affected", "host")
        actors = attempt.with_role("actor", "ip")
        if not hosts or not actors:
            continue
        group = (hosts[0].id, actors[0].id, _bucket(attempt.finding_time))
        groups[group].append(attempt)
        roles[group] = (hosts[0], actors[0])
    for group, tries in groups.items():
        host_id, actor_id, bucket = group
        if f"{host_id}:{actor_id}:{bucket}" in covered:
            continue  # access followed: the access incident tells this story
        host, actor = roles[group]
        match = await rules.brute_force_on_exposed_service(session, host, actor, tries)
        if match is not None:
            await _store(session, f"brute-force:{host_id}:{actor_id}:{bucket}", match, [], stats)


async def _resolve_quiet(session: AsyncSession, now: datetime, stats: CorrelationStats) -> None:
    """Resolve incidents whose state findings are all resolved and that saw no event for 7 days."""
    open_ids = (
        await session.scalars(
            select(Incident.id).where(Incident.status.in_(("open", "acknowledged")))
        )
    ).all()
    for incident_id in open_ids:
        rows = (
            await session.execute(
                select(
                    Finding.state,
                    Finding.status,
                    Finding.time,
                    Finding.last_seen,
                    Finding.resolved_job_id,
                    Finding.source_id,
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
        if any(r.status != "resolved" for r in states):
            continue
        if events and max(r.last_seen for r in events) > now - QUIET:
            continue
        resolved_by: dict[str, Any] = {"kind": "quiet", "days": QUIET.days}
        if states:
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


async def correlate(
    session: AsyncSession, *, since: datetime | None = None, now: datetime | None = None
) -> CorrelationStats:
    """Run every rule over findings since ``since`` (all of them if None), then resolve quiet
    incidents and recompute every entity's risk. Commits."""
    now = now or datetime.now(UTC)
    stats = CorrelationStats()
    covered = await _access(session, since, stats)
    await _brute_force(session, since, covered, stats)
    await session.flush()
    await _resolve_quiet(session, now, stats)
    await recompute(session)
    await session.commit()
    return stats


__all__ = ["CorrelationStats", "correlate"]
