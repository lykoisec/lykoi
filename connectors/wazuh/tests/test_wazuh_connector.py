# SPDX-License-Identifier: AGPL-3.0-or-later
"""The Wazuh connector against data recorded from a Wazuh 4.14.9 lab."""

import asyncio
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
import pytest

from lykoi.connectors.sdk import (
    ApiSource,
    CheckFailed,
    CheckResult,
    EntityKind,
    EntityRef,
    IngestMode,
    RawRecord,
    RelationshipKind,
    RelationshipRef,
    Strength,
)
from lykoi.connectors.sdk.testing import load_recorded
from lykoi.connectors.wazuh import WazuhConnector
from lykoi.connectors.wazuh.client import WazuhClient, WazuhError
from lykoi.connectors.wazuh.config import WazuhConfig, WazuhSecrets
from lykoi.connectors.wazuh.connector import _parse_time
from lykoi.connectors.wazuh.mapping import alert_severity

FIXTURE = Path(__file__).parent / "fixtures" / "lab-4.14.9.jsonl"
RECORDS = load_recorded(FIXTURE)

CONFIG = {
    "manager_url": "https://wazuh.example:55000",
    "indexer_url": "https://wazuh.example:9200",
    "manager_username": "lykoi-reader",
    "indexer_username": "lykoi-reader",
    "instance": "wazuh-lab",
}
SECRETS = {"manager_password": "manager-secret", "indexer_password": "indexer-secret"}


def connector() -> WazuhConnector:
    return WazuhConnector.build(CONFIG, SECRETS)


def _of(kind: str) -> list[RawRecord]:
    return [r for r in RECORDS if r.kind == kind]


def _alert(rule_id: str) -> RawRecord:
    return next(r for r in _of("alert") if str(r.data["rule"]["id"]) == rule_id)  # type: ignore[index, call-overload]


def _entities(record: RawRecord) -> list[EntityRef]:
    return [r for r in connector().entities(record) if isinstance(r, EntityRef)]


def test_declares_itself() -> None:
    assert issubclass(WazuhConnector, ApiSource)
    assert WazuhConnector.modes() == {IngestMode.CONNECT}
    assert WazuhConnector.info.name == "wazuh"


def test_settings_are_validated_and_secrets_hidden() -> None:
    wazuh = connector()

    assert wazuh.settings.instance_id == "wazuh-lab"
    assert "manager-secret" not in repr(wazuh.secrets)
    with pytest.raises(ValueError):
        WazuhConnector.build({**CONFIG, "manager_url": "not a url"}, SECRETS)
    with pytest.raises(ValueError):
        WazuhConnector.build(CONFIG, {"manager_password": "x"})


def test_instance_defaults_to_the_manager_address() -> None:
    config = {k: v for k, v in CONFIG.items() if k != "instance"}

    assert WazuhConnector.build(config, SECRETS).settings.instance_id == "wazuh.example:55000"


def test_the_fixture_covers_every_record_kind() -> None:
    assert {r.kind for r in RECORDS} == {"agent", "port", "sca_check", "vulnerability", "alert"}


def test_every_record_maps_without_errors() -> None:
    wazuh = connector()
    for record in RECORDS:
        findings = [f.model_dump(mode="json", exclude_none=True) for f in wazuh.normalize(record)]
        refs = list(wazuh.entities(record))

        assert refs, record.kind
        for finding in findings:
            assert finding["finding_info"]["uid"] and finding["finding_info"]["title"]
            assert finding["class_uid"] in (2003, 2004)
            assert finding["time"] > 0


def test_agents_become_hosts_with_their_ip() -> None:
    noble = next(r for r in _of("agent") if r.data["name"] == "ubuntu-noble")
    refs = list(connector().entities(noble))
    host, ip, link = refs

    assert isinstance(host, EntityRef) and host.kind is EntityKind.HOST
    assert [(i.scheme, i.value, host.strength_of(i)) for i in host.identifiers] == [
        ("wazuh_agent", "wazuh-lab:002", Strength.STRONG),
        ("hostname", "ubuntu-noble", Strength.WEAK),
    ]
    assert host.attributes["os"] == "Ubuntu 24.04.5 LTS"
    # A private address lives in the manager's network until the source declares one.
    assert (
        isinstance(ip, EntityRef) and ip.identifiers[0].value == "wazuh:wazuh-lab|192.168.139.128"
    )
    assert ip.identifiers[0].scheme == "scoped_ip" and ip.display_name == "192.168.139.128"
    assert isinstance(link, RelationshipRef) and link.kind is RelationshipKind.HAS_IP
    assert list(connector().normalize(noble)) == []


def test_loopback_and_odd_addresses_do_not_become_ip_entities() -> None:
    manager = next(r for r in _of("agent") if r.data["id"] == "000")

    assert [r.kind for r in connector().entities(manager)] == [EntityKind.HOST]


def test_ipv6_agent_addresses_are_normalised() -> None:
    lab = next(r for r in _of("agent") if r.data["name"] == "ubuntu-lab")
    ip = _entities(lab)[1]

    assert ip.identifiers[0].value == "wazuh:wazuh-lab|fd07:b51a:cc66:0:c8d5:55ff:feda:c58e"


def test_listening_ports_become_services_exposed_by_the_host() -> None:
    port = _of("port")[0]
    host, service, link = connector().entities(port)

    assert isinstance(host, EntityRef) and host.kind is EntityKind.HOST
    assert isinstance(service, EntityRef) and service.kind is EntityKind.SERVICE
    assert service.strong_identifiers[0].value.startswith("wazuh:wazuh-lab:")
    assert isinstance(link, RelationshipRef) and link.kind is RelationshipKind.EXPOSES
    assert list(connector().normalize(port)) == []


@pytest.mark.parametrize(("process", "name"), [("sshd", "22/tcp (sshd)"), (" ", "22/tcp")])
def test_a_service_is_named_after_its_process_when_wazuh_knows_it(process: str, name: str) -> None:
    port = _of("port")[0]
    data = {**port.data, "local": {"port": 22}, "protocol": "tcp", "process": process}
    service = list(connector().entities(port.model_copy(update={"data": data})))[1]

    assert isinstance(service, EntityRef) and service.display_name == name


def test_failed_sca_checks_are_compliance_findings() -> None:
    check = _of("sca_check")[0]
    (finding,) = connector().normalize(check)
    body = finding.model_dump(mode="json", exclude_none=True)

    assert body["class_uid"] == 2003
    assert body["compliance"]["status_id"] == 3  # Fail
    assert body["finding_info"]["uid"].startswith("sca:")
    assert body["resources"][0]["uid"].startswith("wazuh-lab:")


def test_vulnerabilities_are_detection_findings_with_the_cve() -> None:
    record = _of("vulnerability")[0]
    vuln: dict[str, Any] = record.data["vulnerability"]  # type: ignore[assignment]
    (finding,) = connector().normalize(record)
    body = finding.model_dump(mode="json", exclude_none=True)

    assert body["class_uid"] == 2004
    assert body["vulnerabilities"][0]["cve"]["uid"] == vuln["id"]
    assert (
        body["severity_id"] == {"Critical": 5, "High": 4, "Medium": 3, "Low": 2}[vuln["severity"]]
    )
    assert body["finding_info"]["title"].startswith(vuln["id"])
    assert [r.role for r in _entities(record)] == ["affected"]


def test_the_ssh_brute_force_success_alert() -> None:
    record = _alert("40112")
    (finding,) = connector().normalize(record)
    body = finding.model_dump(mode="json", exclude_none=True)
    refs = _entities(record)

    assert body["severity_id"] == 4  # level 12: High
    assert (
        body["finding_info"]["title"] == "Multiple authentication failures followed by a success."
    )
    assert {"name": "data.srcip", "type_id": 2, "value": "203.0.113.45"} in body["observables"]
    # ATT&CK goes where OCSF expects it, so correlation rules need no Wazuh knowledge.
    assert [a["technique"]["uid"] for a in body["finding_info"]["attacks"]] == ["T1078", "T1110"]
    assert body["finding_info"]["attacks"][0]["technique"]["name"] == "Valid Accounts"
    # The rule is the OCSF analytic, so the core groups every alert of it into one problem.
    assert body["finding_info"]["analytic"] == {
        "uid": "40112",
        "name": "Multiple authentication failures followed by a success.",
        "type": "Rule",
        "type_id": 1,
    }
    assert [(r.kind, r.role) for r in refs] == [
        (EntityKind.HOST, "affected"),
        (EntityKind.IP, "actor"),
        (EntityKind.USER, "target"),
    ]
    assert refs[0].identifiers[0].value == "wazuh-lab:002"
    assert refs[1].identifiers[0].value == "203.0.113.45"


def test_alert_query_filters_level_time_and_ignored_rules() -> None:
    since = datetime(2026, 11, 20, tzinfo=UTC)
    plain = connector().alert_query(since)
    quiet = WazuhConnector.build({**CONFIG, "ignore_rule_ids": ["510"]}, SECRETS).alert_query(since)

    assert {"range": {"timestamp": {"gte": "2026-11-20T00:00:00+00:00"}}} in plain["bool"]["filter"]
    wanted = plain["bool"]["filter"][1]["bool"]
    assert wanted["minimum_should_match"] == 1
    assert {"range": {"rule.level": {"gte": 7}}} in wanted["should"]
    assert "must_not" not in plain["bool"]
    assert quiet["bool"]["must_not"] == [{"terms": {"rule.id": ["510"]}}]


def test_alerts_correlation_reads_come_whatever_their_level() -> None:
    """A failed SSH login (level 5, T1110.001) and a successful one (level 3, T1078)
    are what "Access after brute force" is made of: the level filter must not drop them."""
    should = connector().alert_query(datetime(2026, 11, 20, tzinfo=UTC))["bool"]["filter"][1]
    prefixes = {s["prefix"]["rule.mitre.id"] for s in should["bool"]["should"] if "prefix" in s}

    assert prefixes == {"T1110", "T1078", "T1098", "T1136"}


def test_alert_levels_map_to_ocsf_severity() -> None:
    assert [alert_severity(level).value for level in (0, 3, 7, 10, 13, 16)] == [1, 2, 3, 4, 5, 5]


def test_wazuh_timestamps_are_parsed() -> None:
    fallback = datetime(2000, 1, 1, tzinfo=UTC)

    assert _parse_time("2026-11-20T11:14:26.080+0000", fallback) == datetime(
        2026, 11, 20, 11, 14, 26, 80000, tzinfo=UTC
    )
    assert _parse_time("2026-11-20T11:14:04+00:00", fallback).hour == 11
    assert _parse_time("2026-11-04T21:26:22.389Z", fallback).day == 4
    assert _parse_time("9999-12-31T23:59:59+00:00", fallback) == fallback
    assert _parse_time(None, fallback) == fallback
    assert _parse_time("yesterday", fallback) == fallback


# The HTTP client, with a fake transport.


class FakeWazuh:
    def __init__(self, agents: int = 3) -> None:
        self.agents = [{"id": f"{i:03d}", "name": f"host-{i}"} for i in range(agents)]
        self.tokens_issued = 0
        self.expire_next = False
        self.searches: list[dict[str, Any]] = []
        self.api_version = "v4.14.9"
        self.search_status = 200
        self.compatibility = False  # the root claims 7.10.2, as Wazuh configures it
        self.nodes_status = 200

    def __call__(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/" and request.url.port == 9200:
            if self.compatibility:
                return httpx.Response(
                    200,
                    json={
                        "version": {"number": "7.10.2"},
                        "tagline": "The OpenSearch Project: https://opensearch.org/",
                    },
                )
            return httpx.Response(200, json={"version": {"number": "2.19.4"}})
        if path == "/_nodes/_local":
            if self.nodes_status != 200:
                return httpx.Response(self.nodes_status)
            return httpx.Response(200, json={"nodes": {"n1": {"version": "2.19.7"}}})
        if path == "/":
            return httpx.Response(200, json={"data": {"api_version": self.api_version}})
        if path == "/security/user/authenticate":
            if (
                request.headers.get("authorization")
                != httpx.BasicAuth("lykoi-reader", "manager-secret")._auth_header
            ):
                return httpx.Response(401)
            self.tokens_issued += 1
            return httpx.Response(200, text=f"token-{self.tokens_issued}")
        if path == "/agents":
            if self.expire_next:
                self.expire_next = False
                return httpx.Response(401)
            offset = int(request.url.params.get("offset", 0))
            limit = int(request.url.params["limit"])
            page = self.agents[offset : offset + limit]
            return httpx.Response(
                200,
                json={
                    "data": {"affected_items": page, "total_affected_items": len(self.agents)},
                    "error": 0,
                },
            )
        if path.endswith("/_search"):
            if self.search_status != 200:
                return httpx.Response(self.search_status)
            body = json.loads(request.content)
            self.searches.append(body)
            start = body.get("search_after", [0])[0]
            last = min(start + body["size"], 25)
            hits = [{"_source": {"n": n}, "sort": [n]} for n in range(start + 1, last + 1)]
            return httpx.Response(200, json={"hits": {"hits": hits}})
        return httpx.Response(404)


def _client(fake: FakeWazuh, page_size: int = 10) -> WazuhClient:
    config = WazuhConfig.model_validate({**CONFIG, "page_size": page_size})
    return WazuhClient(
        config, WazuhSecrets.model_validate(SECRETS), transport=httpx.MockTransport(fake)
    )


def test_client_pages_through_server_api_lists() -> None:
    fake = FakeWazuh(agents=25)

    async def run() -> list[dict[str, Any]]:
        async with _client(fake) as client:
            return [a async for a in client.manager_items("/agents")]

    assert [a["id"] for a in asyncio.run(run())] == [f"{i:03d}" for i in range(25)]
    assert fake.tokens_issued == 1


def test_client_authenticates_again_when_the_token_expires() -> None:
    fake = FakeWazuh()

    async def run() -> None:
        async with _client(fake) as client:
            await client.manager_get("/agents", {"offset": 0, "limit": 10})
            fake.expire_next = True
            await client.manager_get("/agents", {"offset": 0, "limit": 10})

    asyncio.run(run())
    assert fake.tokens_issued == 2


def test_client_reports_refused_credentials_without_leaking_them() -> None:
    fake = FakeWazuh()
    secrets = WazuhSecrets.model_validate({**SECRETS, "manager_password": "wrong-password"})
    client = WazuhClient(
        WazuhConfig.model_validate(CONFIG), secrets, transport=httpx.MockTransport(fake)
    )

    async def run() -> None:
        async with client:
            await client.manager_get("/agents")

    with pytest.raises(WazuhError) as error:
        asyncio.run(run())
    assert "wrong-password" not in str(error.value)


def test_client_pages_through_indexer_searches_with_search_after() -> None:
    fake = FakeWazuh()

    async def run() -> list[int]:
        async with _client(fake) as client:
            return [
                h["_source"]["n"]
                async for h in client.indexer_search("idx", {"match_all": {}}, [{"n": "asc"}])
            ]

    assert asyncio.run(run()) == list(range(1, 26))
    assert [s.get("search_after") for s in fake.searches] == [None, [10], [20]]


# Connection checks (gap G20)


def _check(handler: Any, secrets: dict[str, str] | None = None) -> CheckResult:
    wazuh = WazuhConnector.build(CONFIG, {**SECRETS, **(secrets or {})})
    wazuh.transport = httpx.MockTransport(handler)
    return asyncio.run(wazuh.check())


def _failure(handler: Any, secrets: dict[str, str] | None = None) -> CheckFailed:
    with pytest.raises(CheckFailed) as error:
        _check(handler, secrets)
    return error.value


def test_check_reports_the_versions() -> None:
    result = _check(FakeWazuh())

    assert result.source_version == "4.14.9"
    assert result.detail == "Wazuh server API 4.14.9, indexer 2.19.4."


@pytest.mark.parametrize(
    ("nodes_status", "said"), [(200, "OpenSearch 2.19.7"), (403, "OpenSearch")]
)
def test_an_indexer_in_compatibility_mode_says_its_real_version(
    nodes_status: int, said: str
) -> None:
    """Wazuh's indexer answers 7.10.2 at its root for Filebeat; that is not its version."""
    fake = FakeWazuh()
    fake.compatibility, fake.nodes_status = True, nodes_status

    assert _check(fake).detail == f"Wazuh server API 4.14.9, indexer {said}."


def test_check_says_which_credentials_were_refused() -> None:
    failure = _failure(FakeWazuh(), {"manager_password": "wrong-password"})

    assert failure.code == "auth"
    assert "lykoi-reader" in str(failure) and "wrong-password" not in str(failure)


def test_check_reports_missing_read_permission() -> None:
    fake = FakeWazuh()
    fake.search_status = 403

    failure = _failure(fake)

    assert failure.code == "permission"
    assert "wazuh-alerts-4.x-*" in str(failure)


def test_check_tells_tls_failures_from_unreachable_hosts() -> None:
    def tls(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError(
            "[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed", request=request
        )

    def down(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("[Errno 111] Connection refused", request=request)

    def slow(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("timed out", request=request)

    assert _failure(tls).code == "tls"
    assert "wazuh.example:55000" in str(_failure(tls))
    assert _failure(down).code == "unreachable"
    assert _failure(slow).code == "unreachable"


def test_check_flags_something_that_is_not_wazuh() -> None:
    assert _failure(lambda request: httpx.Response(404, text="<html>")).code == "invalid_response"


def test_sub_techniques_also_name_their_parent() -> None:
    from lykoi.connectors.wazuh.mapping import attacks

    (found,) = attacks({"id": ["T1098.004"], "technique": ["SSH Authorized Keys"]}) or []

    assert found.technique is not None and found.technique.uid == "T1098"
    assert found.sub_technique is not None and found.sub_technique.uid == "T1098.004"
    assert attacks({}) is None


# The machine's inventory and logins (ADR 0015), recorded from the same lab

INVENTORY = load_recorded(Path(__file__).parent / "fixtures" / "lab-4.14.9-inventory.jsonl")


def _links(records: list[RawRecord], c: WazuhConnector | None = None) -> set[tuple[str, str, str]]:
    found: set[tuple[str, str, str]] = set()
    for record in records:
        for ref in (c or connector()).entities(record):
            if isinstance(ref, RelationshipRef):
                found.add(
                    (
                        ref.kind.value,
                        ref.source_entity.display_name or "",
                        ref.target_entity.identifiers[0].value,
                    )
                )
    return found


def test_every_address_of_an_agent_is_in_the_managers_network() -> None:
    links = _links([r for r in INVENTORY if r.kind == "address"])

    assert ("has_ip", "ubuntu-noble", "wazuh:wazuh-lab|192.168.139.128") in links
    assert (
        "has_ip",
        "ubuntu-noble",
        "wazuh:wazuh-lab|fd07:b51a:cc66:0:c828:7bff:fe33:e773",
    ) in links
    assert not any("fe80" in target for _, _, target in links)  # link-local names no network


def test_a_declared_network_joins_the_agents_addresses_to_it() -> None:
    joined = WazuhConnector.build({**CONFIG, "network_scope": "aws:subnet-0abc"}, SECRETS)
    links = _links([r for r in INVENTORY if r.kind == "address"], joined)

    assert ("has_ip", "ubuntu-noble", "aws:subnet-0abc|192.168.139.128") in links
    with pytest.raises(ValueError):
        WazuhConnector.build({**CONFIG, "network_scope": "Not A Scope!"}, SECRETS)


def test_the_os_host_name_is_a_hint_never_a_merge() -> None:
    lab = next(r for r in INVENTORY if r.kind == "os" and r.data["agent_name"] == "ubuntu-lab")
    (host,) = _entities(lab)

    names = {(i.scheme, i.value, host.strength_of(i)) for i in host.identifiers}
    assert ("hostname", "ubuntu", Strength.WEAK) in names  # the machine calls itself ubuntu
    assert host.attributes["os"] == "Ubuntu 26.04.1 LTS (Resolute Raccoon)"


def test_an_ec2_instance_id_from_the_agent_is_the_same_host_as_prowlers() -> None:
    from lykoi.connectors.wazuh.connector import AWS_INSTANCE

    record = RawRecord(
        source="wazuh",
        kind="hardware",
        observed_at=datetime(2026, 11, 23, tzinfo=UTC),
        data={"agent_id": "002", "agent_name": "web-01", "aws_instance_id": "i-0abc12345678def90"},
    )
    (host,) = _entities(record)

    assert [i.value for i in host.strong_identifiers] == ["wazuh-lab:002", "i-0abc12345678def90"]
    assert AWS_INSTANCE.fullmatch("i-0abc1234") and AWS_INSTANCE.fullmatch("i-0abc12345678def90")
    assert not AWS_INSTANCE.fullmatch("VMware-56 4d 2b 1f") and not AWS_INSTANCE.fullmatch("0")


def test_logins_link_the_account_to_the_machine() -> None:
    # Rule 40112, failures then a success (T1078): the account logged into the host.
    alert = connector().entities(_alert("40112"))
    logins = [
        r
        for r in alert
        if isinstance(r, RelationshipRef) and r.kind is RelationshipKind.LOGGED_INTO
    ]
    assert [(r.source_entity.display_name, r.target_entity.display_name) for r in logins] == [
        ("ubuntu", "ubuntu-noble")
    ]
    # The attacker's address reached the agent's.
    assert ("connected_to", "203.0.113.45", "wazuh:wazuh-lab|192.168.139.128") in _links(
        [_alert("40112")]
    )
    # A brute force with no success is no login.
    assert not any(
        isinstance(r, RelationshipRef) and r.kind is RelationshipKind.LOGGED_INTO
        for r in connector().entities(_alert("5712"))
    )
    # An account with a session open now has logged in; one without has not.
    account = next(r for r in INVENTORY if r.kind == "account")
    assert (
        connector().entities(
            account.model_copy(update={"data": {**account.data, "logged_in": False}})
        )
        == []
    )
    (session,) = connector().entities(
        account.model_copy(update={"data": {**account.data, "logged_in": True}})
    )
    assert isinstance(session, RelationshipRef) and session.kind is RelationshipKind.LOGGED_INTO


def test_the_inventory_keeps_no_secrets() -> None:
    text = (Path(__file__).parent / "fixtures" / "lab-4.14.9-inventory.jsonl").read_text()
    for field in ("password", "board_serial", "cmd", "home", "uid"):
        assert field not in text


class _Inventory:
    """Answers the syscollector endpoints the way Wazuh 4.14 does; os and hardware
    take no paging (they refuse ``limit``)."""

    def __init__(self, serial: str) -> None:
        self.serial = serial
        self.paged: list[str] = []

    async def manager_items(self, path: str, params: Any = None) -> Any:
        self.paged.append(path)
        items: dict[str, list[dict[str, Any]]] = {
            "netaddr": [{"iface": "eth0", "address": "10.0.1.5", "netmask": "255.255.255.0"}],
            "users": [
                {
                    "user": {"name": "web", "shell": "/bin/bash", "password_status": "active"},
                    "login": {"status": 1},
                },
                {"user": {"name": "daemon", "shell": "/usr/sbin/nologin"}, "login": {}},
            ],
        }
        for item in items[path.rsplit("/", 1)[-1]]:
            yield item

    async def manager_get(self, path: str, params: Any = None) -> Any:
        assert params is None, "os and hardware refuse paging"
        item = (
            {"hostname": "ip-10-0-1-5.ec2.internal", "os": {"name": "Ubuntu", "version": "24.04"}}
            if path.endswith("/os")
            else {"board_serial": self.serial, "cpu": {"name": "x"}}
        )
        return {"data": {"affected_items": [item]}}


@pytest.mark.parametrize(
    ("serial", "instance"), [("i-0abc12345678def90", True), ("VMware-56 4d", False)]
)
def test_the_inventory_keeps_only_what_names_something(serial: str, instance: bool) -> None:
    fake = _Inventory(serial)
    context = {"agent_id": "002", "agent_name": "web-01"}

    async def run() -> list[RawRecord]:
        return [
            r
            async for r in connector()._inventory(fake, context, datetime(2026, 11, 23, tzinfo=UTC))  # type: ignore[arg-type]
        ]

    records = asyncio.run(run())

    kinds = [r.kind for r in records]
    assert kinds == ["address", "os", *(["hardware"] if instance else []), "account"]
    assert fake.paged == ["/syscollector/002/netaddr", "/syscollector/002/users"]
    stored = json.dumps([r.data for r in records])
    for dropped in ("password", "netmask", "cpu", "daemon", "VMware"):
        assert dropped not in stored


# The live pass (ADR 0021)


def test_the_live_pass_reads_only_new_alerts() -> None:
    fake = FakeWazuh()
    wazuh = WazuhConnector.build(CONFIG, SECRETS)
    wazuh.transport = httpx.MockTransport(fake)
    since = datetime(2026, 11, 26, 13, 0, tzinfo=UTC)

    async def run() -> list[RawRecord]:
        return [r async for r in wazuh.collect_live(since=since)]

    records = asyncio.run(run())

    assert WazuhConnector.live_seconds == 30
    assert {r.kind for r in records} == {"alert"}
    # One search, on the alerts index, from the cursor: no agents, inventory or CVEs.
    (search,) = fake.searches
    assert {"range": {"timestamp": {"gte": since.isoformat()}}} in search["query"]["bool"]["filter"]
    assert fake.tokens_issued == 0  # the manager API is not called at all


def test_a_ca_pasted_into_one_line_still_verifies() -> None:
    """The portal's field is one line: a pasted PEM loses its line breaks."""
    pem = (Path(__file__).parents[2] / "sdk" / "tests" / "fixtures" / "test-ca.pem").read_text()

    pasted = WazuhConfig.model_validate({**CONFIG, "ca_cert_pem": pem.replace("\n", "")})
    empty = WazuhConfig.model_validate({**CONFIG, "ca_cert_pem": "  "})

    assert pasted.ca_cert_pem == pem
    assert empty.ca_cert_pem is None
    with pytest.raises(ValueError, match="private key"):
        WazuhConfig.model_validate(
            {**CONFIG, "ca_cert_pem": "-----BEGIN PRIVATE KEY-----AAAA-----END PRIVATE KEY-----"}
        )


def test_a_failing_collection_says_why_as_the_check_does() -> None:
    """A collection that fails shows the same words as the connection test, never the
    raw SSL error."""

    def tls(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError(
            "[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed", request=request
        )

    wazuh = WazuhConnector.build(CONFIG, SECRETS)
    wazuh.transport = httpx.MockTransport(tls)

    async def collect() -> None:
        async for _ in wazuh.collect():
            pass

    async def live() -> None:
        async for _ in wazuh.collect_live():
            pass

    for run in (collect, live):
        with pytest.raises(CheckFailed) as failed:
            asyncio.run(run())
        assert failed.value.code == "tls"
        assert str(failed.value).startswith("The TLS certificate of wazuh.example")
