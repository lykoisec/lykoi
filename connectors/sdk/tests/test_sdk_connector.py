# SPDX-License-Identifier: AGPL-3.0-or-later
"""Tests for the connector interfaces, with small example connectors."""

import asyncio
import io
import json
from collections.abc import AsyncIterator, Iterable, Iterator
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from typing import BinaryIO

import pytest
from pydantic import BaseModel, ValidationError

from lykoi.connectors.sdk import (
    RELATIONSHIP_PAIRS,
    ApiSource,
    Connector,
    ConnectorInfo,
    EntityKind,
    EntityRef,
    FileSource,
    Identifier,
    IngestMode,
    ManagedSource,
    RawRecord,
    RelationshipKind,
    RelationshipRef,
    RunnerSpec,
    Strength,
    address_identifier,
    image_entity,
    strength,
)
from lykoi.connectors.sdk.testing import load_recorded

FIXTURE = Path(__file__).parent / "fixtures" / "example.jsonl"


class ExampleFinding(BaseModel):
    """Stand-in for a py-ocsf-models class."""

    message: str
    time: datetime


class ExampleConnector(ApiSource, FileSource):
    info = ConnectorInfo(name="example", version="0.0.0", supported_source_versions=">=1.0")

    def __init__(self, records: list[RawRecord]) -> None:
        self._records = records

    async def collect(self, *, since: datetime | None = None) -> AsyncIterator[RawRecord]:
        for record in self._records:
            if since is None or record.observed_at >= since:
                yield record

    def parse(self, stream: BinaryIO) -> Iterator[RawRecord]:
        for line in stream:
            if line.strip():
                yield RawRecord.model_validate_json(line)

    def normalize(self, record: RawRecord) -> Iterable[BaseModel]:
        yield ExampleFinding(message=str(record.data["rule"]), time=record.observed_at)

    def entities(self, record: RawRecord) -> Iterable[EntityRef | RelationshipRef]:
        host = EntityRef(
            kind=EntityKind.HOST,
            identifiers=(Identifier(scheme="hostname", value=str(record.data["host"])),),
        )
        ip = EntityRef(
            kind=EntityKind.IP,
            identifiers=(Identifier(scheme="ip", value=str(record.data["ip"])),),
        )
        return [
            host,
            ip,
            RelationshipRef(kind=RelationshipKind.HAS_IP, source_entity=host, target_entity=ip),
        ]


class ScanParams(BaseModel):
    target: str


class ExampleScanner(ManagedSource):
    info = ConnectorInfo(name="scanner", version="0.0.0", supported_source_versions=">=2")
    runner = RunnerSpec(tool="scan", version="2.1.0", params=ScanParams)

    def build_argv(self, params: BaseModel, output: str) -> list[str]:
        assert isinstance(params, ScanParams)
        return ["scan", "--output", output, "--", params.target]

    def parse(self, stream: BinaryIO) -> Iterator[RawRecord]:
        for item in json.load(stream):
            yield RawRecord(
                source="scanner", kind="finding", observed_at=datetime.now(UTC), data=item
            )

    def normalize(self, record: RawRecord) -> Iterable[BaseModel]:
        return []

    def entities(self, record: RawRecord) -> Iterable[EntityRef | RelationshipRef]:
        return []


async def _collect_all(connector: ApiSource, since: datetime | None) -> list[RawRecord]:
    return [record async for record in connector.collect(since=since)]


def test_load_recorded_normalises_times_to_utc() -> None:
    records = load_recorded(FIXTURE)

    assert len(records) == 2
    assert records[0].observed_at == datetime(2026, 11, 19, 9, 15, tzinfo=UTC)


def test_collect_filters_by_since() -> None:
    connector = ExampleConnector(load_recorded(FIXTURE))

    recent = asyncio.run(_collect_all(connector, since=datetime(2026, 11, 19, 9, 18, tzinfo=UTC)))

    assert [record.data["host"] for record in recent] == ["db-01"]


def test_parse_reads_a_results_file() -> None:
    connector = ExampleConnector([])

    with FIXTURE.open("rb") as stream:
        records = list(connector.parse(stream))

    assert len(records) == 2


def test_normalize_and_entities_work_on_recorded_data() -> None:
    connector = ExampleConnector([])
    record = load_recorded(FIXTURE)[1]

    findings = list(connector.normalize(record))
    refs = list(connector.entities(record))

    # Attacker-controlled text stays an opaque string.
    assert findings == [
        ExampleFinding(message="<script>alert(1)</script>", time=record.observed_at)
    ]
    assert [ref.kind for ref in refs] == [EntityKind.HOST, EntityKind.IP, RelationshipKind.HAS_IP]


def test_modes_come_from_the_base_classes() -> None:
    assert ExampleConnector.modes() == {IngestMode.CONNECT, IngestMode.IMPORT}
    assert ExampleScanner.modes() == {IngestMode.IMPORT, IngestMode.MANAGED}


def test_managed_source_builds_an_argument_list() -> None:
    scanner = ExampleScanner()
    params = scanner.runner.params.model_validate({"target": "web-01; rm -rf /"})

    argv = scanner.build_argv(params, "/out/r.json")

    # The hostile value stays one argument after --: no shell, never an option.
    assert argv == ["scan", "--output", "/out/r.json", "--", "web-01; rm -rf /"]
    assert [p.model_dump() for p in ExampleScanner.job_params({"target": "a"})] == [{"target": "a"}]
    assert next(scanner.parse(io.BytesIO(b'[{"id": 1}]'))).data == {"id": 1}


def test_connector_must_implement_every_step() -> None:
    class Incomplete(Connector):
        info = ConnectorInfo(name="incomplete", version="0", supported_source_versions="*")

        def normalize(self, record: RawRecord) -> Iterable[BaseModel]:
            return []

    with pytest.raises(TypeError):
        Incomplete()  # type: ignore[abstract]


def test_identifiers_are_normalised() -> None:
    assert (
        Identifier(scheme="hostname", value="  Web-01.Example.COM ").value == "web-01.example.com"
    )
    assert Identifier(scheme="ip", value="2606:4700:0000::0042").value == "2606:4700::42"
    assert Identifier(scheme="fqdn", value="Shop.Example.COM.").value == "shop.example.com"
    assert (
        Identifier(scheme="url_origin", value="HTTPS://Shop.example.com/cart?id=1").value
        == "https://shop.example.com:443"
    )
    assert Identifier(scheme="url_origin", value="http://[2606:4700::42]").value == (
        "http://[2606:4700::42]:80"
    )
    assert (
        Identifier(scheme="endpoint", value="203.0.113.7:0443/TCP").value == "203.0.113.7:443/tcp"
    )
    assert (
        Identifier(scheme="scoped_ip", value=" aws:vpc-0abc|10.0.1.5 ").value
        == "aws:vpc-0abc|10.0.1.5"
    )
    assert Identifier(scheme="sha256", value="A" * 64).value == "a" * 64
    assert (
        Identifier(scheme="aws_arn", value="arn:aws:s3:::My-Bucket").value
        == "arn:aws:s3:::My-Bucket"
    )


def test_identifier_strength() -> None:
    instance = Identifier(scheme="aws_instance_id", value="i-0abc")
    assert strength(EntityKind.HOST, instance) is Strength.STRONG
    assert strength(EntityKind.HOST, Identifier(scheme="hostname", value="web-01")) is (
        Strength.WEAK
    )

    ref = EntityRef(
        kind=EntityKind.HOST,
        identifiers=(
            Identifier(scheme="hostname", value="web-01"),
            Identifier(scheme="wazuh_agent", value="manager-1:003"),
        ),
    )
    assert [i.scheme for i in ref.strong_identifiers] == ["wazuh_agent"]


def test_a_name_is_strong_only_on_the_kind_it_names() -> None:
    fqdn = Identifier(scheme="fqdn", value="shop.example.com")
    assert strength(EntityKind.DOMAIN, fqdn) is Strength.STRONG
    assert strength(EntityKind.HOST, fqdn) is Strength.WEAK
    origin = Identifier(scheme="url_origin", value="https://shop.example.com")
    assert strength(EntityKind.WEB_APP, origin) is Strength.STRONG
    assert strength(EntityKind.SERVICE, origin) is Strength.WEAK
    address = Identifier(scheme="ip", value="203.0.113.7")
    assert strength(EntityKind.IP, address) is Strength.STRONG
    assert strength(EntityKind.HOST, address) is Strength.WEAK


def test_an_endpoint_is_strong_only_at_a_global_address() -> None:
    def on_service(value: str) -> Strength:
        return strength(EntityKind.SERVICE, Identifier(scheme="endpoint", value=value))

    assert on_service("8.8.8.8:53/udp") is Strength.STRONG
    assert on_service("10.0.1.5:22/tcp") is Strength.WEAK  # repeats in every network
    assert on_service("ip-10-0-1-5.ec2.internal:22/tcp") is Strength.WEAK


def test_addresses_are_identified_within_their_network() -> None:
    assert address_identifier("8.8.8.8", "wazuh:lab") == Identifier(scheme="ip", value="8.8.8.8")
    assert address_identifier("10.0.1.5", "aws:vpc-0abc") == Identifier(
        scheme="scoped_ip", value="aws:vpc-0abc|10.0.1.5"
    )
    unspecified = "0.0.0.0"  # noqa: S104 - an address to reject, not one to bind
    for meaningless in ("127.0.0.1", "::1", "169.254.169.254", unspecified, "224.0.0.1", "nope"):
        assert address_identifier(meaningless, "wazuh:lab") is None
    with pytest.raises(ValidationError):
        Identifier(scheme="ip", value="10.0.1.5")  # private: needs its network
    with pytest.raises(ValidationError):
        Identifier(scheme="scoped_ip", value="aws:vpc-0abc|8.8.8.8")  # global: one everywhere


def test_relationships_join_only_the_pairs_the_model_allows() -> None:
    host = EntityRef(
        kind=EntityKind.HOST, identifiers=(Identifier(scheme="aws_instance_id", value="i-1"),)
    )
    role = EntityRef(
        kind=EntityKind.ROLE,
        identifiers=(Identifier(scheme="aws_arn", value="arn:aws:iam::123456789012:role/app"),),
    )
    assert RelationshipRef(kind=RelationshipKind.RUNS_AS, source_entity=host, target_entity=role)
    with pytest.raises(ValidationError, match="cannot join role to host"):
        RelationshipRef(kind=RelationshipKind.RUNS_AS, source_entity=role, target_entity=host)
    assert all(RELATIONSHIP_PAIRS[kind] for kind in RelationshipKind)


def test_invalid_identifiers_are_rejected() -> None:
    with pytest.raises(ValidationError):
        Identifier(scheme="ip", value="999.1.1.1")
    with pytest.raises(ValidationError):
        Identifier(scheme="hostname", value="   ")
    for scheme, value in [
        ("endpoint", "203.0.113.7:99999/tcp"),
        ("endpoint", "203.0.113.7:443/icmp"),
        ("url_origin", "ftp://files.example.com"),
        ("scoped_ip", "10.0.1.5"),
        ("sha256", "abc"),
    ]:
        with pytest.raises(ValidationError):
            Identifier(scheme=scheme, value=value)  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        Identifier(scheme="favourite_colour", value="blue")  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        EntityRef(kind=EntityKind.HOST, identifiers=())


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


def test_connector_name_format() -> None:
    with pytest.raises(ValidationError):
        ConnectorInfo(name="Wazuh Manager", version="0", supported_source_versions="*")


def test_image_names_take_dockers_canonical_form() -> None:
    def name(value: str) -> str:
        return Identifier(scheme="image_name", value=value).value

    assert (
        name("nginx:1.27") == name("docker.io/library/nginx:1.27") == "docker.io/library/nginx:1.27"
    )
    assert name("nginx") == "docker.io/library/nginx:latest"
    assert name("acme/web:2") == "docker.io/acme/web:2"
    assert name("ghcr.io/Acme/Web:1.4") == "ghcr.io/acme/web:1.4"
    assert name("registry:5000/team/app:v1") == "registry:5000/team/app:v1"


def test_an_image_reference_is_named_by_digest_and_tag() -> None:
    digest = "sha256:" + "b" * 64
    pinned = image_entity(f"ghcr.io/acme/web:1.4@{digest}")
    by_digest = image_entity(f"ghcr.io/acme/web@{digest}")
    by_tag = image_entity("nginx:1.27")

    assert pinned and [i.scheme for i in pinned.identifiers] == ["image_digest", "image_name"]
    assert by_digest and [i.scheme for i in by_digest.identifiers] == ["image_digest"]  # not latest
    assert by_tag and by_tag.reference_identifiers == by_tag.identifiers
    assert image_entity("") is None
