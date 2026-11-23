# SPDX-License-Identifier: AGPL-3.0-or-later
"""Retention: what goes after how long, and what never goes."""

import asyncio
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from lykoi.core.db.models import (
    AuditEntry,
    Entity,
    EntityMerge,
    Finding,
    FindingEntity,
    Incident,
    IncidentFinding,
    Job,
    Relationship,
    Source,
)
from lykoi.core.retention import Policy, apply

NOW = datetime(2026, 11, 23, 12, 0, tzinfo=UTC)


def ago(days: int) -> datetime:
    return NOW - timedelta(days=days)


async def scenario(session: AsyncSession) -> dict[str, Any]:
    source = Source(connector="wazuh", name="lab", mode="connect")
    session.add(source)
    await session.flush()
    for moment in (ago(120), ago(100), ago(10), NOW):
        await session.execute(text("SELECT lykoi_ensure_findings_partition(:ts)"), {"ts": moment})

    def finding(name: str, status: str, resolved: datetime | None) -> Finding:
        return Finding(
            id=uuid.uuid4(),
            time=ago(120),
            source_id=source.id,
            dedup_key=name,
            class_uid=2004,
            category_uid=2,
            severity_id=3,
            title=name,
            problem_key=f"x:{name}",
            problem_title=name,
            status=status,
            ocsf={},
            last_seen=ago(100),
            state=True,
            resolved_at=resolved,
        )

    def entity(name: str, seen: datetime) -> Entity:
        return Entity(
            id=uuid.uuid4(), kind="host", display_name=name, first_seen=seen, last_seen=seen
        )

    old_fixed, new_fixed, evidence, still_open = (
        finding("old-fixed", "resolved", ago(100)),
        finding("new-fixed", "resolved", ago(10)),
        finding("evidence", "resolved", ago(100)),
        finding("still-open", "new", None),
    )
    gone, busy, merged, recent, peer = (
        entity("gone", ago(200)),
        entity("busy", ago(200)),
        entity("merged", ago(200)),
        entity("recent", ago(10)),
        entity("peer", ago(10)),
    )
    incident = Incident(
        id=uuid.uuid4(),
        title="Persistence after access",
        severity_id=5,
        rule_id="r",
        first_seen=ago(100),
        last_seen=ago(100),
        status="open",
    )
    session.add_all(
        [old_fixed, new_fixed, evidence, still_open, gone, busy, merged, recent, peer, incident]
    )
    await session.flush()
    session.add_all(
        [
            IncidentFinding(
                incident_id=incident.id, finding_id=evidence.id, finding_time=evidence.time
            ),
            FindingEntity(
                finding_id=still_open.id,
                finding_time=still_open.time,
                entity_id=busy.id,
                role="affected",
            ),
            EntityMerge(survivor_id=merged.id, merged_id=peer.id, reason="manual"),
            Relationship(
                kind="has_ip",
                from_entity_id=recent.id,
                to_entity_id=peer.id,
                first_seen=ago(200),
                last_seen=ago(200),
            ),
            Relationship(
                kind="exposes",
                from_entity_id=recent.id,
                to_entity_id=busy.id,
                first_seen=ago(10),
                last_seen=ago(10),
            ),
            Job(source_id=source.id, kind="collect", status="succeeded", finished_at=ago(40)),
            Job(source_id=source.id, kind="collect", status="succeeded", finished_at=ago(5)),
            Job(source_id=source.id, kind="collect", status="running"),
            AuditEntry(
                at=ago(400), method="GET", route="/v1/findings", status=200, outcome="allowed"
            ),
            AuditEntry(
                at=ago(10), method="GET", route="/v1/findings", status=200, outcome="allowed"
            ),
        ]
    )
    await session.commit()

    removed = await apply(session, Policy(), NOW)
    return {
        "removed": removed,
        "findings": set(await session.scalars(select(Finding.dedup_key))),
        "entities": set(await session.scalars(select(Entity.display_name))),
        "relationships": set(await session.scalars(select(Relationship.kind))),
        "jobs": sorted(str(s) for s in await session.scalars(select(Job.status))),
        "audit": len(list(await session.scalars(select(AuditEntry.id)))),
    }


def test_retention_removes_only_what_no_longer_matters(fresh_database_url: str) -> None:
    async def go() -> dict[str, Any]:
        engine = create_async_engine(fresh_database_url)
        try:
            async with async_sessionmaker(engine, expire_on_commit=False)() as session:
                return await scenario(session)
        finally:
            await engine.dispose()

    result = asyncio.run(go())

    # Resolved 100 days ago goes; resolved 10 days ago, open, or an incident's evidence stays.
    assert result["findings"] == {"new-fixed", "evidence", "still-open"}
    # Unseen for 200 days goes, unless it has open findings or a merge to undo.
    assert result["entities"] == {"busy", "merged", "recent", "peer"}
    assert result["relationships"] == {"exposes"}
    assert result["jobs"] == ["running", "succeeded"]
    assert result["audit"] == 1
    assert result["removed"].summary() == (
        "1 findings, 1 jobs, 1 audit, 1 relationships, 1 entities"
    )


def test_a_policy_is_whole_days(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LYKOI_RETENTION_RESOLVED_DAYS", "30")
    assert Policy.from_env().resolved_days == 30
    monkeypatch.setenv("LYKOI_RETENTION_AUDIT_DAYS", "0")
    with pytest.raises(ValueError):
        Policy.from_env()
