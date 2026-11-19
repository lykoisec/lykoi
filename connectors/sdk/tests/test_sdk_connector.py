# SPDX-License-Identifier: AGPL-3.0-or-later
"""Tests for the connector interface, using a minimal example connector."""

import asyncio
from collections.abc import AsyncIterator, Iterable
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path

import pytest
from pydantic import BaseModel, ValidationError

from lykoi.connectors.sdk import (
    Connector,
    ConnectorInfo,
    EntityRef,
    RawRecord,
    RelationshipRef,
)
from lykoi.connectors.sdk.testing import load_recorded

FIXTURE = Path(__file__).parent / "fixtures" / "example.jsonl"


class ExampleFinding(BaseModel):
    """Stand-in for a py-ocsf-models class."""

    message: str
    time: datetime


class ExampleConnector(Connector):
    info = ConnectorInfo(name="example", version="0.0.0", supported_source_versions=">=1.0")

    def __init__(self, records: list[RawRecord]) -> None:
        self._records = records

    async def collect(self, *, since: datetime | None = None) -> AsyncIterator[RawRecord]:
        for record in self._records:
            if since is None or record.observed_at >= since:
                yield record

    def normalize(self, record: RawRecord) -> Iterable[BaseModel]:
        yield ExampleFinding(message=str(record.data["rule"]), time=record.observed_at)

    def entities(self, record: RawRecord) -> Iterable[EntityRef | RelationshipRef]:
        host = EntityRef(
            kind="host", identifiers={"hostname": str(record.data["host"])}, source="example"
        )
        ip = EntityRef(kind="ip", identifiers={"address": str(record.data["ip"])}, source="example")
        return [host, ip, RelationshipRef(kind="has_ip", source_entity=host, target_entity=ip)]


async def _collect_all(connector: Connector, since: datetime | None) -> list[RawRecord]:
    return [record async for record in connector.collect(since=since)]


def test_load_recorded_normalises_times_to_utc() -> None:
    records = load_recorded(FIXTURE)

    assert len(records) == 2
    assert records[0].observed_at == datetime(2026, 11, 19, 9, 15, tzinfo=UTC)
    assert records[0].observed_at.utcoffset() == timedelta(0)


def test_collect_filters_by_since() -> None:
    connector = ExampleConnector(load_recorded(FIXTURE))

    everything = asyncio.run(_collect_all(connector, since=None))
    recent = asyncio.run(_collect_all(connector, since=datetime(2026, 11, 19, 9, 18, tzinfo=UTC)))

    assert len(everything) == 2
    assert [record.data["host"] for record in recent] == ["db-01"]


def test_normalize_and_entities_work_on_recorded_data() -> None:
    connector = ExampleConnector([])
    record = load_recorded(FIXTURE)[1]

    findings = list(connector.normalize(record))
    refs = list(connector.entities(record))

    # Attacker-controlled text stays an opaque string.
    assert findings == [
        ExampleFinding(message="<script>alert(1)</script>", time=record.observed_at)
    ]
    assert [ref.kind for ref in refs] == ["host", "ip", "has_ip"]


def test_connector_must_implement_every_step() -> None:
    class Incomplete(Connector):
        info = ConnectorInfo(name="incomplete", version="0", supported_source_versions="*")

        def normalize(self, record: RawRecord) -> Iterable[BaseModel]:
            return []

    with pytest.raises(TypeError):
        Incomplete()  # type: ignore[abstract]


def test_raw_record_rejects_naive_datetimes() -> None:
    with pytest.raises(ValidationError):
        RawRecord(source="example", kind="alert", observed_at=datetime(2026, 11, 19), data={})


def test_raw_record_is_immutable() -> None:
    record = RawRecord(
        source="example",
        kind="alert",
        observed_at=datetime(2026, 11, 19, tzinfo=timezone(timedelta(hours=2))),
        data={},
    )

    with pytest.raises(ValidationError):
        record.kind = "agent"  # type: ignore[misc]


def test_entity_kind_is_restricted() -> None:
    with pytest.raises(ValidationError):
        EntityRef(kind="printer", identifiers={}, source="example")  # type: ignore[arg-type]
