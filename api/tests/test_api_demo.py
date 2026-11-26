# SPDX-License-Identifier: AGPL-3.0-or-later
"""The demo: loaded through the real pipeline, with the scenario and the hard cases."""

import asyncio
from collections.abc import Iterator
from datetime import UTC, datetime
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from sqlalchemy.orm import Session

from lykoi.api.app import create_app
from lykoi.api.demo import DemoError, load, wazuh
from lykoi.api.settings import Settings
from lykoi.core import jobs
from lykoi.core.db import normalise_url
from lykoi.core.db.models import IntelIndicator, Source

NOW = datetime(2026, 11, 21, 12, 0, tzinfo=UTC)
FINDING_KINDS = {"sca_check", "vulnerability", "alert"}


class Demo:
    def __init__(self, client: TestClient, token: str) -> None:
        self.client = client
        self.headers = {"Authorization": f"Bearer {token}"}

    def get(self, path: str, **params: Any) -> Any:
        response = self.client.get(path, headers=self.headers, params=params)
        assert response.status_code == 200, response.text
        return response.json()


@pytest.fixture
def demo(fresh_database_url: str) -> Iterator[Demo]:
    loaded = load(fresh_database_url, NOW, scale=0.05)
    with TestClient(create_app(Settings(database_url=fresh_database_url))) as client:
        yield Demo(client, loaded.token)


def test_the_full_demo_has_over_ten_thousand_findings_and_is_the_same_every_time() -> None:
    first = [r.model_dump() for r in wazuh.records(NOW)]
    second = [r.model_dump() for r in wazuh.records(NOW)]

    assert first == second
    assert sum(r["kind"] in FINDING_KINDS for r in first) > 10_000
    assert all(r["observed_at"] <= NOW for r in first)


def test_demo_sources_say_so_and_are_never_read(demo: Demo, fresh_database_url: str) -> None:
    """They point at tools that do not exist: no collection, scan, live pass or test."""
    sources = demo.get("/v1/sources")["items"]
    wazuh_demo = next(s for s in sources if s["name"] == "Wazuh (demo)")

    runs = demo.client.post(f"/v1/sources/{wazuh_demo['id']}/runs", headers=demo.headers)
    test = demo.client.post(f"/v1/sources/{wazuh_demo['id']}/test", headers=demo.headers)

    async def due() -> int:
        engine = create_async_engine(normalise_url(fresh_database_url))
        async with async_sessionmaker(engine)() as session:
            queued = await jobs.schedule_due(session)
        await engine.dispose()
        return queued

    assert sources and all(s["demo"] for s in sources)
    assert runs.status_code == 409 and "demo source" in runs.json()["detail"]
    assert test.status_code == 409
    assert asyncio.run(due()) == 0  # whatever their schedule and their last run say


def test_sources_and_runners_show_every_state(demo: Demo) -> None:
    sources = {s["name"]: s for s in demo.get("/v1/sources")["items"]}
    runners = demo.get("/v1/runners")

    assert sources["Wazuh (demo)"]["status"] == "ok"
    assert sources["Wazuh EU (demo)"]["status"] == "error"
    assert "refused" in sources["Wazuh EU (demo)"]["status_detail"]
    assert [(r["connector"], r["state"]) for r in runners] == [
        ("nuclei", "no_token"),
        ("prowler", "not_running"),
        ("trivy", "no_token"),
    ]
    main = sources["Wazuh (demo)"]["id"]
    (run,) = demo.get(f"/v1/sources/{main}/runs")["items"]
    assert run["status"] == "succeeded" and run["result"]["records"] > 0


def test_the_brute_force_on_web_prod_03_is_there_with_its_actors(demo: Demo) -> None:
    (group,) = demo.get("/v1/findings/groups", q="followed by a success")["items"]
    (finding,) = demo.get("/v1/findings", problem_key=group["key"])["items"]

    assert group["severity"] == "high"
    assert sorted((e["kind"], e["display_name"], e["role"]) for e in finding["entities"]) == [
        ("host", "web-prod-03", "affected"),
        ("ip", wazuh.ATTACKER, "actor"),
        ("user", "deploy", "target"),
    ]
    cve = demo.get("/v1/findings/groups/cve:CVE-2024-6387")
    assert cve["entities"] == 5 and cve["severity"] == "high"


def test_the_hard_cases_are_present(demo: Demo) -> None:
    hosts = {e["display_name"] for e in demo.get("/v1/entities", kind="host", limit=500)["items"]}
    users = {e["display_name"] for e in demo.get("/v1/entities", kind="user")["items"]}
    ipv6 = demo.get("/v1/entities", kind="ip", q="2001:db8:85a3")["items"]
    hostile = demo.get("/v1/findings/groups", q="suspicious user agent")["items"]
    (probe,) = demo.get("/v1/findings", problem_key=hostile[0]["key"])["items"]
    long_rule = demo.get("/v1/findings/groups/wazuh:rule:100310")

    assert wazuh.LONG_HOST in hosts and len(wazuh.LONG_HOST) == 63
    assert {"josé.martínez", "김민준"} <= users
    assert [e["display_name"] for e in ipv6] == ["2001:db8:85a3::8a2e:370:7334"]
    assert wazuh.HTML in probe["title"]
    assert wazuh.HTML in demo.get(f"/v1/findings/{probe['id']}")["ocsf"]["raw_data"]
    assert len(long_rule["title"]) > 150


def test_a_reinstalled_agent_is_suggested_as_a_merge(demo: Demo) -> None:
    current = next(
        e
        for e in demo.get("/v1/entities", kind="host", q="web-prod-03")["items"]
        if e["last_seen"].startswith("2026-11-21")
    )

    (suggestion,) = demo.get(f"/v1/entities/{current['id']}/merge-suggestions")

    assert suggestion["entity"]["display_name"] == "web-prod-03"
    assert ("hostname", "web-prod-03") in {(i["scheme"], i["value"]) for i in suggestion["shared"]}


def test_the_demo_only_loads_into_an_empty_install(fresh_database_url: str) -> None:
    load(fresh_database_url, NOW, scale=0.01)

    with pytest.raises(DemoError, match="already has sources"):
        load(fresh_database_url, NOW, scale=0.01)


def test_the_demo_attack_is_one_critical_incident_among_paths(
    demo: Demo, fresh_database_url: str
) -> None:
    from sqlalchemy import create_engine, select
    from sqlalchemy.orm import Session

    from lykoi.core.db.models import Incident

    engine = create_engine(fresh_database_url)
    with Session(engine) as session:
        incidents = session.scalars(select(Incident)).all()
    engine.dispose()

    assert sorted(i.rule_id for i in incidents) == [
        "lykoi.admin-without-mfa",
        "lykoi.brute-force-on-exposed-service",
        "lykoi.exploited-vulnerability-exposed",
        "lykoi.exploited-vulnerability-exposed",
        "lykoi.exposed-runs-as-admin",
        "lykoi.persistence-after-access",
    ]
    (incident,) = [i for i in incidents if i.rule_id == "lykoi.persistence-after-access"]
    assert incident.title == "Persistence after access on web-prod-03"
    assert incident.severity_id == 5
    names = {c["name"] for c in incident.explanation["conditions"]}
    assert {"Brute force", "Access", "Persistence", "Vulnerable host"} <= names


def test_incidents_explain_themselves_and_drive_risk(demo: Demo) -> None:
    queue = demo.get("/v1/incidents", count="true")
    (incident,) = [i for i in queue["items"] if i["rule_name"] == "Persistence after access"]
    detail = demo.get(f"/v1/incidents/{incident['id']}")
    host = next(e for e in incident["entities"] if e["role"] == "affected" and e["kind"] == "host")

    assert queue["total"] == 6
    assert (incident["severity"], incident["rule_name"]) == ("critical", "Persistence after access")
    assert incident["sources"] == ["Wazuh (demo)"]
    assert {e["role"] for e in incident["entities"]} >= {"affected", "actor"}
    conditions = detail["explanation"]["conditions"]
    times = [c["time"] for c in conditions]
    assert times == sorted(times)
    # Each condition says how severe it is; a vulnerability, whether it is exploited.
    assert all(c["severity"] for c in conditions)
    vulnerable = [c for c in conditions if c["name"] == "Vulnerable host"]
    assert vulnerable and any(c["exploitation"] and c["exploitation"]["kev"] for c in vulnerable)
    assert all(c["exploitation"] is None for c in conditions if c["name"] != "Vulnerable host")
    assert {r["name"] for r in detail["explanation"]["also_matched"]} >= {
        "Access after brute force"
    }
    assert detail["next_steps"] and len(detail["finding_list"]) == incident["findings"]
    assert incident["id"] in {
        i["id"] for i in demo.get("/v1/incidents", entity_id=host["id"])["items"]
    }
    before = demo.get(f"/v1/entities/{host['id']}")["risk"]
    assert incident["id"] in {r["incident_id"] for r in before}

    resolved = demo.client.patch(
        f"/v1/incidents/{incident['id']}", json={"status": "resolved"}, headers=demo.headers
    )

    assert resolved.status_code == 200, resolved.text
    assert resolved.json()["resolved_by"]["kind"] == "token"
    # Its points leave the host's risk (the score itself may stay at the 100 cap).
    after = demo.get(f"/v1/entities/{host['id']}")["risk"]
    assert incident["id"] not in {r["incident_id"] for r in after}
    assert incident["id"] not in {i["id"] for i in demo.get("/v1/incidents")["items"]}
    assert len(demo.get("/v1/incidents", status="resolved")["items"]) == 1


def test_posture_uses_the_risk_scale(demo: Demo) -> None:
    posture = demo.get("/v1/posture")
    domains = {d["domain"]: d for d in posture["domains"]}

    assert posture["open_incidents"] == {"critical": 4, "high": 1, "medium": 1}
    assert posture["entities_above_70"] >= 1
    assert 0 < domains["vulnerability"]["score"] <= 100
    assert domains["vulnerability"]["open_findings"]["high"] > 0
    assert domains["cloud"]["score"] > 0  # the demo's AWS account, through Prowler
    assert domains["vulnerability"]["covered"]


def test_a_feed_covers_threat_intelligence_even_when_nothing_matches(
    demo: Demo, fresh_database_url: str
) -> None:
    def covered() -> bool:
        domains = {d["domain"]: d for d in demo.get("/v1/posture")["domains"]}
        return bool(domains["threat_intel"]["covered"])

    before = covered()  # KEV and EPSS weigh CVEs; they list no addresses
    engine = create_engine(fresh_database_url)
    with Session(engine) as session:
        feed = session.scalars(select(Source).where(Source.connector == "intel")).first()
        assert feed is not None
        session.add(
            IntelIndicator(
                source_id=feed.id,
                scheme="ip",
                value="198.51.100.250",  # documentation range: nothing in the demo has it
                feed="ThreatFox",
                threat="test",
                confidence=100,
                collected_at=NOW,
            )
        )
        session.commit()
    engine.dispose()

    assert (before, covered()) == (False, True)


def test_the_demo_world_meets_across_sources(demo: Demo) -> None:
    """ADR 0015 on the demo: one server seen by Wazuh, AWS and the shop's scan, and the
    paths that make it and an account dangerous."""
    (host,) = [
        h
        for h in demo.get("/v1/entities", kind="host", q="web-prod-03")["items"]
        if "AWS production (demo)" in h["sources"]
    ]
    assert {"Wazuh (demo)", "AWS production (demo)"} <= set(host["sources"])
    # Wazuh declares the agents' network: AWS and Wazuh name one private address.
    (private,) = demo.get("/v1/entities", kind="ip", q="10.20.1.13")["items"]
    assert {"Wazuh (demo)", "AWS production (demo)"} <= set(private["sources"])
    hosts = demo.get(f"/v1/entities/{private['id']}/graph", depth=1)["nodes"]
    assert any(n["display_name"] == "web-prod-03" for n in hosts)

    incidents = {
        i["rule_name"]: i
        for i in demo.get("/v1/incidents", limit=20)["items"]
        if i["title"].endswith(("web-prod-03", "dev"))
    }
    exposed = demo.get(
        f"/v1/incidents/{incidents['Exploited vulnerability exposed to the internet']['id']}"
    )
    steps = {(s["from"], s["relationship"], s["to"]) for s in exposed["explanation"]["path"]}
    assert {e["name"] for e in exposed["entities"]} >= {"203.0.113.10", "shop.example.com"}
    assert ("shop.example.com", "resolves to", "203.0.113.10") in steps
    assert ("web-prod-03", "has IP", "203.0.113.10") in steps
    admin = demo.get(f"/v1/incidents/{incidents['Administrator rights without MFA']['id']}")
    assert [(s["from"], s["to"]) for s in admin["explanation"]["path"]] == [
        ("dev", "Admins"),
        ("Admins", "AdministratorAccess"),
    ]
    # The role the runner found the instance runs as (aws_context.py).
    server = demo.get(
        f"/v1/incidents/{incidents['Exposed to the internet with administrator rights']['id']}"
    )
    assert ("web-prod-03", "runs as", "web-prod") in {
        (s["from"], s["relationship"], s["to"]) for s in server["explanation"]["path"]
    }
    # Their findings come from several tools, not only the path: the point of Lykoi.
    assert {f["source_name"] for f in exposed["finding_list"]} == {
        "Wazuh (demo)",
        "Shop scan (demo)",
    }
    assert {f["source_name"] for f in server["finding_list"]} == {
        "AWS production (demo)",
        "Shop scan (demo)",
    }
