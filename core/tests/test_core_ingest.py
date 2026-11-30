# SPDX-License-Identifier: AGPL-3.0-or-later
"""Secrets, connector discovery, entity resolution, ingest and the job queue."""

import asyncio
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable, Iterable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, ClassVar, cast

import pytest
from pydantic import BaseModel
from sqlalchemy import delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from lykoi.connectors.sdk import (
    ApiSource,
    CheckFailed,
    ConnectorInfo,
    EntityKind,
    EntityRef,
    Identifier,
    RawRecord,
    RelationshipRef,
)
from lykoi.connectors.sdk.testing import load_recorded
from lykoi.core import connectors, jobs, own_scans, secrets, worker
from lykoi.core.correlation import correlate
from lykoi.core.db.models import (
    Entity,
    EntityIdentifier,
    EntityMerge,
    EntitySource,
    Finding,
    FindingEntity,
    Incident,
    Job,
    Relationship,
    RiskContribution,
    ScanWindow,
    Source,
)
from lykoi.core.ingest import ingest
from lykoi.core.resolution import resolve_missing
from lykoi.core.resolve import canonical, resolve, undo
from lykoi.core.sources import SourceError, record_run

FIXTURE = (
    Path(__file__).resolve().parents[2]
    / "connectors"
    / "wazuh"
    / "tests"
    / "fixtures"
    / "lab-4.14.9.jsonl"
)
NOW = datetime(2026, 11, 20, 12, 0, tzinfo=UTC)
KEY = secrets.generate_key()
WAZUH_SETTINGS = {
    "manager_url": "https://wazuh.example:55000",
    "indexer_url": "https://wazuh.example:9200",
    "manager_username": "reader",
    "indexer_username": "reader",
    "instance": "wazuh-lab",
}


def run[T](url: str, scenario: Callable[[AsyncSession], Awaitable[T]]) -> T:
    async def _go() -> T:
        engine = create_async_engine(url)
        try:
            async with async_sessionmaker(engine, expire_on_commit=False)() as session:
                return await scenario(session)
        finally:
            await engine.dispose()

    return asyncio.run(_go())


async def _source(session: AsyncSession, connector: str = "wazuh", **values: Any) -> uuid.UUID:
    source = Source(
        connector=connector, name=f"{connector}-{uuid.uuid4().hex[:6]}", mode="connect", **values
    )
    session.add(source)
    await session.commit()
    return source.id


def _wazuh() -> Any:
    cls = connectors.get("wazuh")
    assert cls is not None
    return cls.build(WAZUH_SETTINGS, {"manager_password": "x", "indexer_password": "y"})


def _host(*identifiers: tuple[str, str], name: str | None = None) -> EntityRef:
    return EntityRef(
        kind=EntityKind.HOST,
        identifiers=tuple(
            Identifier.model_validate({"scheme": s, "value": v}) for s, v in identifiers
        ),
        display_name=name,
    )


# Secrets and discovery


def test_secrets_round_trip_and_fail_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    token = secrets.encrypt({"password": "s3cret"}, KEY)

    assert "s3cret" not in token
    assert secrets.decrypt(token, KEY) == {"password": "s3cret"}
    with pytest.raises(secrets.SecretKeyError):
        secrets.decrypt(token, secrets.generate_key())
    monkeypatch.delenv("LYKOI_SECRET_KEY", raising=False)
    with pytest.raises(secrets.SecretKeyError, match="not set"):
        secrets.encrypt({"a": "b"})


def test_connectors_are_discovered_through_entry_points() -> None:
    assert "wazuh" in connectors.available()
    assert connectors.get("nonexistent") is None


# Resolution


def test_resolution_reuses_entities_by_strong_identifier(fresh_database_url: str) -> None:
    async def scenario(session: AsyncSession) -> tuple[uuid.UUID, uuid.UUID, uuid.UUID]:
        first = await resolve(
            session,
            _host(("wazuh_agent", "m:001"), ("hostname", "web-01")),
            source_id=None,
            seen=NOW,
        )
        again = await resolve(session, _host(("wazuh_agent", "m:001")), source_id=None, seen=NOW)
        other = await resolve(session, _host(("hostname", "web-01")), source_id=None, seen=NOW)
        await session.commit()
        return first, again, other

    first, again, other = run(fresh_database_url, scenario)

    assert first == again
    assert other != first  # a shared hostname is weak: no merge


def test_two_strong_identifiers_of_one_thing_merge_into_the_oldest(fresh_database_url: str) -> None:
    async def scenario(session: AsyncSession) -> dict[str, Any]:
        agent = await resolve(
            session, _host(("wazuh_agent", "m:001"), name="web-01"), source_id=None, seen=NOW
        )
        ec2 = await resolve(
            session,
            _host(("aws_instance_id", "i-0abc"), name="web-01"),
            source_id=None,
            seen=NOW + timedelta(hours=1),
        )
        ip = await resolve(
            session,
            EntityRef(
                kind=EntityKind.IP,
                identifiers=(Identifier(scheme="scoped_ip", value="m|10.0.0.5"),),
            ),
            source_id=None,
            seen=NOW,
        )
        session.add(
            Relationship(
                kind="has_ip", from_entity_id=ec2, to_entity_id=ip, first_seen=NOW, last_seen=NOW
            )
        )
        await session.flush()
        both = await resolve(
            session,
            _host(("wazuh_agent", "m:001"), ("aws_instance_id", "i-0abc")),
            source_id=None,
            seen=NOW,
        )
        await session.commit()
        merge = (await session.scalars(select(EntityMerge))).one()
        return {
            "agent": agent,
            "ec2": ec2,
            "both": both,
            "canonical_ec2": await canonical(session, ec2),
            "survivor_ids": set(
                (
                    await session.scalars(
                        select(EntityIdentifier.value).where(EntityIdentifier.entity_id == agent)
                    )
                ).all()
            ),
            "relationship_from": await session.scalar(select(Relationship.from_entity_id)),
            "merge": (merge.survivor_id, merge.merged_id, merge.reason, merge.scheme),
            **(await _undo_and_look(session, merge.id, ec2)),
        }

    result = run(fresh_database_url, scenario)

    assert result["both"] == result["agent"] == result["canonical_ec2"]
    assert result["survivor_ids"] == {"m:001", "i-0abc"}
    assert result["relationship_from"] == result["agent"]
    assert result["merge"] == (result["agent"], result["ec2"], "identifier", "aws_instance_id")
    # Undoing puts the EC2 entity back with its identifier and relationship.
    assert result["after_undo"] == {
        "canonical_ec2": result["ec2"],
        "ec2_ids": {"i-0abc"},
        "relationship_from": result["ec2"],
    }


async def _undo_and_look(
    session: AsyncSession, merge_id: uuid.UUID, ec2: uuid.UUID
) -> dict[str, Any]:
    await undo(session, merge_id)
    await session.commit()
    return {
        "after_undo": {
            "canonical_ec2": await canonical(session, ec2),
            "ec2_ids": set(
                (
                    await session.scalars(
                        select(EntityIdentifier.value).where(EntityIdentifier.entity_id == ec2)
                    )
                ).all()
            ),
            "relationship_from": await session.scalar(select(Relationship.from_entity_id)),
        }
    }


def _image(*identifiers: tuple[str, str]) -> EntityRef:
    return EntityRef(
        kind=EntityKind.CONTAINER_IMAGE,
        identifiers=tuple(
            Identifier.model_validate({"scheme": s, "value": v}) for s, v in identifiers
        ),
    )


def test_an_image_named_before_its_digest_is_one_entity_and_can_be_split(
    fresh_database_url: str,
) -> None:
    """ADR 0015: a pod names nginx:1.27; Trivy later reports its digest and adopts it."""

    async def scenario(session: AsyncSession) -> dict[str, Any]:
        by_name = await resolve(
            session, _image(("image_name", "nginx:1.27")), source_id=None, seen=NOW
        )
        again = await resolve(
            session, _image(("image_name", "nginx:1.27")), source_id=None, seen=NOW
        )
        scanned = await resolve(
            session,
            _image(("image_digest", "sha256:" + "a" * 64), ("image_name", "nginx:1.27")),
            source_id=None,
            seen=NOW + timedelta(hours=1),
        )
        await session.commit()
        merge = (await session.scalars(select(EntityMerge))).one()
        adopted = await canonical(session, by_name)
        # The next pod that names the tag lands on the scanned image.
        later = await resolve(
            session, _image(("image_name", "nginx:1.27")), source_id=None, seen=NOW
        )
        await undo(session, merge.id)
        await session.commit()
        return {
            "by_name": by_name,
            "again": again,
            "scanned": scanned,
            "adopted": adopted,
            "later": later,
            "reason": merge.reason,
            "split": await canonical(session, by_name),
            "live": await session.scalar(
                select(func.count()).select_from(Entity).where(Entity.merged_into.is_(None))
            ),
        }

    result = run(fresh_database_url, scenario)

    assert result["again"] == result["by_name"]  # one placeholder per name, not one per pod
    assert result["scanned"] != result["by_name"] and result["adopted"] == result["scanned"]
    assert result["later"] == result["scanned"] and result["reason"] == "adoption"
    assert result["split"] == result["by_name"] and result["live"] == 2  # undone: two again


def test_identified_entities_never_merge_by_name(fresh_database_url: str) -> None:
    async def scenario(session: AsyncSession) -> list[uuid.UUID]:
        return [
            await resolve(
                session,
                _image(("image_digest", "sha256:" + c * 64), ("image_name", "nginx:1.27")),
                source_id=None,
                seen=NOW,
            )
            for c in "ab"
        ]

    one, other = run(fresh_database_url, scenario)
    assert one != other  # a tag that moved: two images, as ADR 0004 asks


def test_a_cloud_resource_becomes_what_a_source_says_it_is(fresh_database_url: str) -> None:
    arn = Identifier(scheme="aws_arn", value="arn:aws:iam::123456789012:role/app")

    async def scenario(session: AsyncSession) -> tuple[uuid.UUID, uuid.UUID, str | None]:
        generic = await resolve(
            session,
            EntityRef(kind=EntityKind.CLOUD_RESOURCE, identifiers=(arn,)),
            source_id=None,
            seen=NOW,
        )
        role = await resolve(
            session, EntityRef(kind=EntityKind.ROLE, identifiers=(arn,)), source_id=None, seen=NOW
        )
        # A source that still says cloud_resource never turns it back.
        await resolve(
            session,
            EntityRef(kind=EntityKind.CLOUD_RESOURCE, identifiers=(arn,)),
            source_id=None,
            seen=NOW,
        )
        await session.commit()
        return generic, role, await session.scalar(select(Entity.kind).where(Entity.id == role))

    generic, role, kind = run(fresh_database_url, scenario)
    assert generic == role and kind == "role"


def test_a_name_is_one_entity_only_on_the_kind_it_names(fresh_database_url: str) -> None:
    def named(kind: EntityKind) -> EntityRef:
        return EntityRef(
            kind=kind, identifiers=(Identifier(scheme="fqdn", value="shop.example.com"),)
        )

    async def scenario(session: AsyncSession) -> list[uuid.UUID]:
        return [
            await resolve(session, named(kind), source_id=None, seen=NOW)
            for kind in (EntityKind.DOMAIN, EntityKind.DOMAIN, EntityKind.HOST, EntityKind.HOST)
        ]

    domain, same_domain, host, other_host = run(fresh_database_url, scenario)
    assert domain == same_domain  # the FQDN is what a domain is
    assert host != other_host  # only a name a host happens to have


# Ingest


def test_ingesting_the_wazuh_lab(fresh_database_url: str) -> None:
    records = load_recorded(FIXTURE)

    async def scenario(session: AsyncSession) -> dict[str, Any]:
        source = await _source(session)
        first = await ingest(session, source, _wazuh(), records)
        second = await ingest(session, source, _wazuh(), records)
        counts = {
            kind: n
            for kind, n in await session.execute(
                select(Entity.kind, func.count())
                .where(Entity.merged_into.is_(None))
                .group_by(Entity.kind)
            )
        }
        return {
            "first": first,
            "second": second,
            "entities": counts,
            "findings": await session.scalar(select(func.count()).select_from(Finding)),
            "relationships": {
                k: n
                for k, n in await session.execute(
                    select(Relationship.kind, func.count()).group_by(Relationship.kind)
                )
            },
        }

    result = run(fresh_database_url, scenario)
    first, second = result["first"], result["second"]

    assert first.skipped == 0
    assert first.findings_new == 45  # 30 SCA checks, 6 vulnerabilities, 9 alerts
    assert second.findings_new == 0 and second.findings_updated == 45
    assert result["findings"] == 45
    assert result["entities"]["host"] == 3
    assert result["entities"]["ip"] >= 3
    assert result["entities"]["service"] == 10
    assert result["relationships"] == {
        "has_ip": 2,
        "exposes": 10,
        "connected_to": 1,  # the brute-forcing address reached the agent
        "logged_into": 1,  # and logged in (rule 40112)
    }


def test_the_brute_force_alert_links_its_entities_with_roles(fresh_database_url: str) -> None:
    records = [r for r in load_recorded(FIXTURE) if r.kind == "alert"]

    async def scenario(session: AsyncSession) -> list[tuple[str, str | None]]:
        source = await _source(session)
        await ingest(session, source, _wazuh(), records)
        finding_id = await session.scalar(
            select(Finding.id).where(
                Finding.title == "Multiple authentication failures followed by a success."
            )
        )
        rows = await session.execute(
            select(FindingEntity.role, Entity.display_name)
            .join(Entity, Entity.id == FindingEntity.entity_id)
            .where(FindingEntity.finding_id == finding_id)
            .order_by(FindingEntity.role)
        )
        return [(role, name) for role, name in rows]

    assert run(fresh_database_url, scenario) == [
        ("actor", "203.0.113.45"),
        ("affected", "ubuntu-noble"),
        ("target", "ubuntu"),
    ]


class Broken(BaseModel):
    pass


class FlakyConnector(ApiSource):
    info = ConnectorInfo(name="flaky", version="0", supported_source_versions="*")
    records: ClassVar[list[RawRecord]] = []

    async def collect(self, *, since: datetime | None = None) -> AsyncIterator[RawRecord]:
        for record in self.records:
            yield record

    def normalize(self, record: RawRecord) -> Iterable[BaseModel]:
        if record.kind == "bad":
            return [Broken()]  # no finding_info: cannot be stored
        return []

    def entities(self, record: RawRecord) -> Iterable[EntityRef | RelationshipRef]:
        return [_host(("source_object", f"flaky:{record.data['n']}"))]


def test_a_bad_record_is_skipped_without_stopping_the_sync(fresh_database_url: str) -> None:
    FlakyConnector.records = [
        RawRecord(source="flaky", kind="bad" if n == 1 else "ok", observed_at=NOW, data={"n": n})
        for n in range(3)
    ]

    async def scenario(session: AsyncSession) -> tuple[int, int, int]:
        source = await _source(session, "flaky")
        stats = await ingest(session, source, FlakyConnector(), FlakyConnector().collect())
        hosts = await session.scalar(select(func.count()).select_from(Entity))
        return stats.records, stats.skipped, hosts or 0

    assert run(fresh_database_url, scenario) == (3, 1, 2)


# Jobs and the worker


def test_due_sources_get_one_collect_job_and_jobs_are_claimed_once(fresh_database_url: str) -> None:
    async def scenario(session: AsyncSession) -> dict[str, Any]:
        due = await _source(session)
        await _source(session, enabled=False)
        await _source(session, last_run_at=datetime.now(UTC))  # ran just now: not due
        queued = await jobs.schedule_due(session)
        queued_again = await jobs.schedule_due(session)
        first = await jobs.claim(session, "w1", jobs.FOR_WORKER)
        second = await jobs.claim(session, "w2", jobs.FOR_WORKER)
        assert first is not None
        await jobs.finish(session, first.id, error="boom")
        status = await session.scalar(select(Job.status).where(Job.id == first.id))
        return {
            "queued": queued,
            "again": queued_again,
            "first": first.source_id,
            "second": second,
            "due": due,
            "status": status,
        }

    result = run(fresh_database_url, scenario)

    assert result["queued"] == 1 and result["again"] == 0
    assert result["first"] == result["due"]
    assert result["second"] is None
    assert result["status"] == "failed"


def test_a_run_given_up_counts_as_the_sources_run_and_is_not_queued_again(
    fresh_database_url: str,
) -> None:
    """Found when a laptop slept: a scan failed three times, the source stayed due, and
    the scheduler queued the same scan again at once, all day long."""

    async def scenario(session: AsyncSession) -> dict[str, Any]:
        source = await _source(session, last_run_at=datetime.now(UTC) - timedelta(days=2))
        job = Job(
            source_id=source,
            kind="collect",
            status="running",
            attempts=jobs.MAX_ATTEMPTS,
            locked_until=datetime.now(UTC) - timedelta(minutes=1),
        )
        session.add(job)
        await session.commit()
        await jobs.recover_stale(session)
        queued = await jobs.schedule_due(session)
        session.expire_all()
        row = await session.get(Source, source)
        assert row is not None
        return {"queued": queued, "status": row.status, "detail": row.status_detail}

    result = run(fresh_database_url, scenario)

    assert result["queued"] == 0
    assert (result["status"], result["detail"]) == ("error", jobs.GAVE_UP)


def test_stale_jobs_are_requeued(fresh_database_url: str) -> None:
    async def scenario(session: AsyncSession) -> str | None:
        source = await _source(session)
        job = await jobs.enqueue(session, source)
        await session.commit()
        await jobs.claim(session, "dead-worker", jobs.FOR_WORKER)
        job_row = await session.get(Job, job.id)
        assert job_row is not None
        job_row.locked_until = datetime.now(UTC) - timedelta(minutes=1)
        await session.commit()
        await jobs.recover_stale(session)
        return await session.scalar(select(Job.status).where(Job.id == job.id))

    assert run(fresh_database_url, scenario) == "queued"


def test_the_worker_collects_and_records_the_run(
    fresh_database_url: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("LYKOI_SECRET_KEY", KEY)
    FlakyConnector.records = [
        RawRecord(source="flaky", kind="ok", observed_at=NOW, data={"n": n}) for n in range(4)
    ]
    monkeypatch.setattr(connectors, "available", lambda: {"flaky": FlakyConnector})

    async def scenario(
        session: AsyncSession,
    ) -> tuple[bool, Source | None, int, dict[str, Any] | None]:
        source = await _source(session, "flaky", secrets_encrypted=secrets.encrypt({}, KEY))
        engine = session.bind
        factory = async_sessionmaker(engine, expire_on_commit=False)
        ran = await worker.run_once(factory, "test-worker")
        session.expire_all()
        return (
            ran,
            await session.get(Source, source),
            await session.scalar(select(func.count()).select_from(Entity)) or 0,
            await session.scalar(select(Job.result).where(Job.source_id == source)),
        )

    ran, source, entities, result = run(fresh_database_url, scenario)

    assert ran is True
    assert source is not None and source.status == "ok"
    assert source.last_success_at is not None
    assert source.status_detail == "4 records, 4 entities, 0 new and 0 updated findings"
    assert entities == 4
    assert result == {
        "records": 4,
        "skipped": 0,
        "entities": 4,
        "findings_new": 0,
        "findings_updated": 0,
        "relationships": 0,
        "resolved": 0,
    }


class LiveConnector(FlakyConnector):
    """Events every 30 s between collections (ADR 0021)."""

    info = ConnectorInfo(name="live", version="0", supported_source_versions="*")
    live_seconds: ClassVar[int | None] = 30
    seen_since: ClassVar[list[datetime | None]] = []
    fail: ClassVar[bool] = False

    async def collect_live(self, *, since: datetime | None = None) -> AsyncIterator[RawRecord]:
        self.seen_since.append(since)
        if self.fail:
            raise SourceError("The indexer refused the search.")
        for record in self.records:
            yield record


def test_a_live_pass_reads_events_between_collections_and_leaves_no_run(
    fresh_database_url: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("LYKOI_SECRET_KEY", KEY)
    LiveConnector.records = [RawRecord(source="live", kind="ok", observed_at=NOW, data={"n": 9})]
    LiveConnector.seen_since, LiveConnector.fail = [], False
    monkeypatch.setattr(
        connectors, "available", lambda: {"live": LiveConnector, "flaky": FlakyConnector}
    )
    collected = datetime.now(UTC) - timedelta(minutes=1)

    async def scenario(session: AsyncSession) -> dict[str, Any]:
        never = await _source(session, "flaky", secrets_encrypted=secrets.encrypt({}, KEY))
        source = await _source(
            session,
            "live",
            secrets_encrypted=secrets.encrypt({}, KEY),
            last_run_at=collected,
            last_success_at=collected,
        )
        factory = async_sessionmaker(session.bind, expire_on_commit=False)
        queued = await jobs.schedule_due(session)  # the new source collects; the other goes live
        kinds = {
            (sid, kind) for sid, kind in await session.execute(select(Job.source_id, Job.kind))
        }
        while await worker.run_once(factory, "test-worker"):
            pass
        session.expire_all()
        row = await session.get(Source, source)
        assert row is not None
        after = {
            "live_success_at": row.live_success_at,
            "live_error": row.live_error,
            "last_run_at": row.last_run_at,
        }
        left = (await session.scalars(select(Job.kind).where(Job.source_id == source))).all()
        again = await jobs.schedule_due(session)  # passed just now: not due yet
        LiveConnector.fail = True
        row.live_at = datetime.now(UTC) - timedelta(minutes=1)
        await session.commit()
        await jobs.schedule_due(session)
        await worker.run_once(factory, "test-worker")
        session.expire_all()
        failed = await session.get(Source, source)
        assert failed is not None
        error = failed.live_error
        kept = (await session.scalars(select(Job.kind).where(Job.source_id == source))).all()
        # Failing: the next pass waits five minutes, not 30 s.
        failed.live_at = datetime.now(UTC) - timedelta(minutes=1)
        await session.commit()
        soon = await jobs.schedule_due(session)
        failed.live_at = datetime.now(UTC) - timedelta(minutes=6)
        await session.commit()
        later = await jobs.schedule_due(session)
        # A collection that works shows the tool answers: the pace comes back.
        await record_run(session, source, started=datetime.now(UTC), ok=True, detail="ok")
        session.expire_all()
        failed = await session.get(Source, source)
        assert failed is not None
        recovered = failed.live_error
        # A source whose collection fails gets no live pass at all.
        await session.execute(delete(Job))
        failed.status, failed.live_at = "error", None
        await session.commit()
        broken = await jobs.schedule_due(session)
        return {
            "kept": kept,
            "soon": soon,
            "later": later,
            "broken": broken,
            "recovered": recovered,
            "error": error,
            "queued": queued,
            "kinds": kinds,
            "never": never,
            "source": source,
            "after": after,
            "left": left,
            "again": again,
            "failed": failed,
        }

    result = run(fresh_database_url, scenario)
    source = result["source"]

    assert result["queued"] == 2
    assert result["kinds"] == {(result["never"], "collect"), (source, "live")}
    assert LiveConnector.seen_since[0] == collected - worker.OVERLAP
    after = result["after"]
    assert after["live_success_at"] is not None and after["live_error"] is None
    assert after["last_run_at"] == collected  # a live pass is not a run
    assert result["left"] == []  # nor is it kept as one
    assert result["again"] == 0
    # The next pass reads from the last one that worked; a failure says why, on the source.
    assert LiveConnector.seen_since[1] == after["live_success_at"] - worker.OVERLAP
    assert result["error"] == "The indexer refused the search."
    assert result["kept"] == []  # a failed pass leaves no job either
    assert (result["soon"], result["later"], result["broken"]) == (0, 1, 0)
    assert result["recovered"] is None


class RefusingConnector(FlakyConnector):
    info = ConnectorInfo(name="refusing", version="0", supported_source_versions="*")

    async def collect(self, *, since: datetime | None = None) -> AsyncIterator[RawRecord]:
        raise CheckFailed("tls", "The TLS certificate of tool.example could not be verified.")
        yield  # pragma: no cover - makes this an async generator


def test_a_collection_that_explains_its_failure_is_shown_as_it_says(
    fresh_database_url: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("LYKOI_SECRET_KEY", KEY)
    monkeypatch.setattr(connectors, "available", lambda: {"refusing": RefusingConnector})

    async def scenario(session: AsyncSession) -> str | None:
        source = await _source(session, "refusing", secrets_encrypted=secrets.encrypt({}, KEY))
        factory = async_sessionmaker(session.bind, expire_on_commit=False)
        await worker.run_once(factory, "test-worker")
        session.expire_all()
        row = await session.get(Source, source)
        return row.status_detail if row else None

    detail = run(fresh_database_url, scenario)

    assert detail == "The TLS certificate of tool.example could not be verified."


def test_a_failing_collection_is_reported_on_the_source(
    fresh_database_url: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(connectors, "available", lambda: {})

    async def scenario(session: AsyncSession) -> Source | None:
        source = await _source(session, "missing")
        factory = async_sessionmaker(session.bind, expire_on_commit=False)
        await worker.run_once(factory, "test-worker")
        session.expire_all()
        return await session.get(Source, source)

    source = run(fresh_database_url, scenario)

    assert source is not None and source.status == "error"
    assert source.status_detail == "The missing connector is not installed."
    assert source.last_success_at is None


def test_state_findings_a_full_collection_no_longer_sees_are_resolved_and_reopen(
    fresh_database_url: str,
) -> None:
    records = load_recorded(FIXTURE)
    patched = next(r for r in records if r.kind == "vulnerability")
    without = [r for r in records if r is not patched]
    first, second, third = (NOW + timedelta(minutes=n) for n in (0, 15, 30))

    async def scenario(session: AsyncSession) -> dict[str, Any]:
        source = await _source(session)
        job = uuid.uuid4()
        await ingest(session, source, _wazuh(), records, collected_at=first)
        await ingest(session, source, _wazuh(), without, collected_at=second)
        resolved = await resolve_missing(session, source, collected_since=second, job_id=job)
        statuses = dict(
            (key, status)
            for key, status in await session.execute(
                select(Finding.dedup_key, Finding.status).where(Finding.state.is_(True))
            )
        )
        alerts_open = await session.scalar(
            select(func.count())
            .select_from(Finding)
            .where(Finding.state.is_(False), Finding.status != "new")
        )
        await ingest(session, source, _wazuh(), records, collected_at=third)
        reopened = await session.scalar(
            select(func.count()).select_from(Finding).where(Finding.status == "resolved")
        )
        job_of = await session.scalar(
            select(Finding.resolved_job_id).where(Finding.resolved_job_id.is_not(None))
        )
        return {
            "resolved": resolved,
            "statuses": statuses,
            "alerts_touched": alerts_open,
            "reopened_left": reopened,
            "job": job_of == job or job_of is None,
        }

    result = run(fresh_database_url, scenario)
    vulnerability = [k for k in result["statuses"] if k.startswith("vuln:")]

    assert result["resolved"] == 1
    assert sorted(result["statuses"].values()).count("resolved") == 1
    assert len(vulnerability) == 6
    assert result["alerts_touched"] == 0  # events are never resolved by absence
    assert result["reopened_left"] == 0  # seen again: open again


def test_the_lab_brute_force_becomes_an_incident_with_risk(fresh_database_url: str) -> None:
    async def scenario(session: AsyncSession) -> dict[str, Any]:
        source = await _source(session)
        await ingest(session, source, _wazuh(), load_recorded(FIXTURE))
        stats = await correlate(session, now=NOW)
        again = await correlate(session, now=NOW)
        incidents = (await session.scalars(select(Incident))).all()
        risky = await session.scalar(select(func.count(func.distinct(RiskContribution.entity_id))))
        return {"stats": stats, "again": again, "incidents": incidents, "risky": risky}

    result = run(fresh_database_url, scenario)
    (incident,) = result["incidents"]
    explanation = incident.explanation

    assert result["stats"].opened == 1 and result["again"].opened == 0
    assert result["again"].updated == 0  # nothing new: the incident is left alone
    # The brute-forced host also has open High vulnerabilities: the incident escalates.
    assert incident.rule_id == "lykoi.access-to-vulnerable-host"
    assert incident.severity_id == 5
    assert explanation["rule"]["name"] == "Access to a vulnerable host"
    assert {"lykoi.access-after-brute-force"} == {r["id"] for r in explanation["also_matched"]}
    names = [c["name"] for c in explanation["conditions"]]
    assert "Access" in names and "Vulnerable host" in names
    roles = {(e["kind"], e["role"]) for e in explanation["entities"]}
    assert {("host", "affected"), ("ip", "actor"), ("user", "target")} <= roles
    assert explanation["next_steps"]
    assert result["risky"] > 0


def test_an_account_created_after_the_break_in_makes_it_persistence(
    fresh_database_url: str,
) -> None:
    """Wazuh's "New user added to the system" is ATT&CK T1136 (Create Account), not
    T1098: both are persistence, ten minutes after the lab's break-in."""
    login = next(
        r
        for r in load_recorded(FIXTURE)
        if r.kind == "alert" and r.data["rule"]["id"] == "40112"  # type: ignore[index, call-overload]
    )
    data: dict[str, Any] = dict(login.data)
    data.update(
        id="1763638000.1",
        timestamp="2026-11-20T11:32:09.678+0000",
        rule={
            "id": "5902",
            "level": 8,
            "description": "New user added to the system.",
            "groups": ["syslog", "adduser"],
            "mitre": {"id": ["T1136"], "technique": ["Create Account"]},
        },
        data={"dstuser": "support2"},
    )
    added = RawRecord(
        source="wazuh",
        kind="alert",
        observed_at=datetime(2026, 11, 20, 11, 32, 9, tzinfo=UTC),
        data=data,
    )

    async def scenario(session: AsyncSession) -> Incident:
        source = await _source(session)
        await ingest(session, source, _wazuh(), [*load_recorded(FIXTURE), added])
        await correlate(session, now=NOW)
        return (await session.scalars(select(Incident))).one()

    incident = run(fresh_database_url, scenario)

    assert incident.rule_id == "lykoi.persistence-after-access"
    persistence = [c for c in incident.explanation["conditions"] if c["name"] == "Persistence"]
    assert [c["title"] for c in persistence] == ["New user added to the system."]


def test_lykois_own_scan_is_suppressed_and_opens_no_incident(fresh_database_url: str) -> None:
    """ADR 0022: the lab's brute force, had it come from a Nuclei run of Lykoi's own."""

    async def scenario(session: AsyncSession) -> dict[str, Any]:
        wazuh = await _source(session)
        nuclei = await _source(session, "nuclei")
        run_job = Job(
            source_id=nuclei,
            kind="run",
            status="succeeded",
            started_at=datetime(2026, 11, 20, 11, 0, tzinfo=UTC),
            finished_at=datetime(2026, 11, 20, 11, 30, tzinfo=UTC),
        )
        session.add(run_job)
        await session.flush()
        session.add(
            ScanWindow(
                job_id=run_job.id,
                address="203.0.113.45",
                source_id=nuclei,
                started_at=run_job.started_at,
            )
        )
        await session.commit()
        await ingest(session, wazuh, _wazuh(), load_recorded(FIXTURE))
        suppressed = await own_scans.mark(session, since=NOW - timedelta(days=2))
        stats = await correlate(session, now=NOW)
        marked = (
            await session.scalars(
                select(Finding.own_scan_job_id).where(Finding.status == "suppressed")
            )
        ).all()
        return {"suppressed": suppressed, "stats": stats, "marked": marked, "job": run_job.id}

    result = run(fresh_database_url, scenario)

    assert result["suppressed"] > 0
    assert set(result["marked"]) == {result["job"]}
    assert result["stats"].opened == 0  # the same evidence opens one without the window


def _lab_alert(rule_id: str, **changes: Any) -> RawRecord:
    """A copy of a lab alert, changed: another moment of the same attack."""
    found = next(
        r
        for r in load_recorded(FIXTURE)
        if r.kind == "alert" and cast(dict[str, Any], r.data)["rule"]["id"] == rule_id
    )
    data: dict[str, Any] = {**found.data, **changes}
    observed = datetime.fromisoformat(str(data["timestamp"]).replace("+0000", "+00:00"))
    return RawRecord(source="wazuh", kind="alert", observed_at=observed, data=data)


def _lab_vulnerability(package_version: str) -> RawRecord:
    """A High vulnerability on the brute-forced host, as after a package upgrade."""

    def wanted(record: RawRecord) -> bool:
        data = cast(dict[str, Any], record.data)
        return (
            record.kind == "vulnerability"
            and data["agent"]["id"] == "002"
            and data["vulnerability"]["severity"] in ("High", "Critical")
        )

    found = next(r for r in load_recorded(FIXTURE) if wanted(r))
    data: dict[str, Any] = {**found.data}
    data["package"] = {**data["package"], "version": package_version}
    return found.model_copy(update={"data": data})


def test_logins_in_different_hours_of_one_break_in_are_one_incident(
    fresh_database_url: str,
) -> None:
    """The lab's login is at 11:22; the same attacker logs in again at 12:05."""
    again = _lab_alert("40112", id="1763640300.9", timestamp="2026-11-20T12:05:00.000+0000")

    async def scenario(session: AsyncSession) -> list[Incident]:
        source = await _source(session)
        await ingest(session, source, _wazuh(), [*load_recorded(FIXTURE), again])
        await correlate(session, now=NOW + timedelta(minutes=30))
        return list((await session.scalars(select(Incident))).all())

    (incident,) = run(fresh_database_url, scenario)
    assert incident.last_seen >= datetime(2026, 11, 20, 12, 5, tzinfo=UTC)


def test_a_resolved_incident_reopens_on_new_activity_not_on_patching(
    fresh_database_url: str,
) -> None:
    async def scenario(session: AsyncSession) -> list[str]:
        source = await _source(session)
        await ingest(session, source, _wazuh(), load_recorded(FIXTURE))
        await correlate(session, now=NOW)
        incident = (await session.scalars(select(Incident))).one()
        incident.status, incident.resolved_by = "resolved", {"kind": "token", "token_id": "x"}
        incident.resolved_at = NOW
        await session.commit()
        states = [incident.status]
        # Patched: the package is newer, still vulnerable. A new finding, not new activity.
        await ingest(session, source, _wazuh(), [_lab_vulnerability("99.0-patched")])
        await correlate(session, now=NOW)
        await session.refresh(incident)
        states.append(incident.status)
        # The attacker logs in again: that reopens it.
        login = _lab_alert("40112", id="1763638900.7", timestamp="2026-11-20T11:40:00.000+0000")
        await ingest(session, source, _wazuh(), [login])
        await correlate(session, now=NOW)
        await session.refresh(incident)
        states.append(incident.status)
        return states

    assert run(fresh_database_url, scenario) == ["resolved", "resolved", "open"]


def test_an_attack_closes_after_a_quiet_week_however_many_cves_the_host_keeps(
    fresh_database_url: str,
) -> None:
    """The host's CVEs are context: some are never fixed, and the attack would stay
    open for ever. They stay open as findings of their own."""

    async def scenario(session: AsyncSession) -> dict[str, Any]:
        source = await _source(session)
        await ingest(session, source, _wazuh(), load_recorded(FIXTURE))
        await correlate(session, now=NOW)
        six_days = await correlate(session, now=NOW + timedelta(days=6))
        eight_days = await correlate(session, now=NOW + timedelta(days=8))
        incident = (await session.scalars(select(Incident))).one()
        open_cves = await session.scalar(
            select(func.count())
            .select_from(Finding)
            .where(Finding.problem_key.startswith("cve:"), Finding.status == "new")
        )
        return {
            "six": six_days.resolved,
            "eight": eight_days.resolved,
            "status": incident.status,
            "by": incident.resolved_by,
            "open_cves": open_cves,
        }

    result = run(fresh_database_url, scenario)

    assert (result["six"], result["eight"]) == (0, 1)
    assert result["status"] == "resolved" and result["by"]["kind"] == "quiet"
    assert result["by"]["detail"].startswith("Still open, as findings of their own: ")
    assert result["by"]["detail"].endswith(" vulnerabilities on the host.")
    assert result["open_cves"] > 0  # closing the attack resolves none of them


def test_a_name_that_is_only_an_id_never_replaces_a_real_one(fresh_database_url: str) -> None:
    async def scenario(session: AsyncSession) -> list[str | None]:
        named = await resolve(
            session,
            _host(("aws_instance_id", "i-0abc"), name="web-prod-03"),
            source_id=None,
            seen=NOW,
        )
        await resolve(
            session, _host(("aws_instance_id", "i-0abc"), name="i-0abc"), source_id=None, seen=NOW
        )
        bare = await resolve(
            session, _host(("aws_instance_id", "i-0def"), name="i-0def"), source_id=None, seen=NOW
        )
        await session.commit()
        return [
            await session.scalar(select(Entity.display_name).where(Entity.id == i))
            for i in (named, bare)
        ]

    # Prowler names an instance by its ID: it keeps Wazuh's name, and stands in when alone.
    assert run(fresh_database_url, scenario) == ["web-prod-03", "i-0def"]


def test_every_source_that_names_an_entity_counts(fresh_database_url: str) -> None:
    async def scenario(session: AsyncSession) -> tuple[int, int]:
        wazuh, aws = await _source(session), await _source(session, "prowler")
        first = await resolve(
            session, _host(("aws_instance_id", "i-0abc")), source_id=wazuh, seen=NOW
        )
        again = await resolve(
            session, _host(("aws_instance_id", "i-0abc")), source_id=aws, seen=NOW
        )
        await session.commit()
        named = await session.scalars(
            select(EntitySource.source_id).where(EntitySource.entity_id == first)
        )
        return len(set(named)), int(first == again)

    # The identifier is Wazuh's (it came first), but AWS reports the same host.
    assert run(fresh_database_url, scenario) == (2, 1)
