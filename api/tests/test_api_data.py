# SPDX-License-Identifier: AGPL-3.0-or-later
"""The built /v1 routes against a database holding the recorded Wazuh lab."""

import asyncio
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select, update
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from sqlalchemy.orm import Session

from lykoi.api.admin import create_runner_token, revoke_runner_tokens, write_secret
from lykoi.api.app import create_app
from lykoi.api.security import Scope, generate_token
from lykoi.api.settings import Settings
from lykoi.connectors.sdk import CheckFailed, CheckResult
from lykoi.connectors.sdk.testing import load_recorded
from lykoi.connectors.wazuh import WazuhConnector
from lykoi.core import risk
from lykoi.core.db.models import ApiToken, EntityIdentifier, Job, Source
from lykoi.core.ingest import ingest
from lykoi.core.secrets import decrypt
from lykoi.core.sources import build

FIXTURE = (
    Path(__file__).resolve().parents[2]
    / "connectors"
    / "wazuh"
    / "tests"
    / "fixtures"
    / "lab-4.14.9.jsonl"
)
WAZUH: dict[str, Any] = {
    "connector": "wazuh",
    "name": "Lab Wazuh",
    "mode": "connect",
    "config": {
        "manager_url": "https://127.0.0.1:1",
        "indexer_url": "https://127.0.0.1:2",
        "manager_username": "reader",
        "indexer_username": "reader",
        "instance": "wazuh-lab",
        "verify_tls": False,
    },
    "secrets": {"manager_password": "manager-secret", "indexer_password": "indexer-secret"},
}
ALL_SCOPES = [s.value for s in Scope if s is not Scope.RUNNER]


class Api:
    """A client with an all-scopes token, on a database of its own."""

    def __init__(self, client: TestClient, url: str, token: str) -> None:
        self.client, self.url = client, url
        self.headers = {"Authorization": f"Bearer {token}"}

    def get(self, path: str, **params: Any) -> Any:
        response = self.client.get(path, headers=self.headers, params=params)
        assert response.status_code == 200, response.text
        return response.json()

    def call(self, method: str, path: str, **kwargs: Any) -> Any:
        return self.client.request(method, path, headers=self.headers, **kwargs)

    def ingest_lab(self, source_id: str) -> None:
        async def go() -> None:
            engine = create_async_engine(self.url)
            async with async_sessionmaker(engine, expire_on_commit=False)() as session:
                source = await session.get(Source, uuid.UUID(source_id))
                assert source is not None
                await ingest(session, source.id, build(source), load_recorded(FIXTURE))
            await engine.dispose()

        asyncio.run(go())


def _token(url: str, scopes: list[str]) -> str:
    new = generate_token()
    engine = create_engine(url)
    with Session(engine) as session:
        session.add(
            ApiToken(
                name="tests", kind="user", token_hash=new.digest, prefix=new.prefix, scopes=scopes
            )
        )
        session.commit()
    engine.dispose()
    return new.plain


@pytest.fixture
def api(fresh_database_url: str) -> Iterator[Api]:
    with TestClient(create_app(Settings(database_url=fresh_database_url))) as client:
        yield Api(client, fresh_database_url, _token(fresh_database_url, ALL_SCOPES))


@pytest.fixture
def lab(api: Api) -> Api:
    source = api.call("POST", "/v1/sources", json=WAZUH)
    assert source.status_code == 201, source.text
    api.ingest_lab(source.json()["id"])
    return api


def _db(api: Api) -> Session:
    return Session(create_engine(api.url))


# Connectors and sources


def test_connectors_describe_their_settings(api: Api) -> None:
    (wazuh,) = [c for c in api.get("/v1/connectors") if c["name"] == "wazuh"]

    assert wazuh["modes"] == ["connect"]
    assert wazuh["display_name"] == "Wazuh" and wazuh["description"]
    assert "manager_url" in wazuh["config_schema"]["properties"]
    assert set(wazuh["secrets_schema"]["required"]) == {"manager_password", "indexer_password"}


def test_creating_a_source_encrypts_its_credentials(api: Api) -> None:
    response = api.call("POST", "/v1/sources", json=WAZUH)
    body = response.json()

    assert response.status_code == 201
    assert body["status"] == "unknown" and body["schedule"] == {"kind": "every", "minutes": 15}
    assert body["secrets_stored"] is True
    assert "secrets" not in body and "manager-secret" not in response.text
    with _db(api) as session:
        stored = session.scalar(select(Source.secrets_encrypted))
    assert stored and "manager-secret" not in stored
    assert api.call("POST", "/v1/sources", json=WAZUH).status_code == 409


def test_a_live_pass_shows_on_its_source_and_never_as_a_run(api: Api) -> None:
    """Wazuh alerts are read every 30 s between collections (ADR 0021)."""
    created = api.call("POST", "/v1/sources", json=WAZUH).json()
    with _db(api) as session:
        session.add(Job(source_id=uuid.UUID(created["id"]), kind="live", status="queued"))
        session.execute(update(Source).values(live_error="The indexer refused the search."))
        session.commit()

    source = api.call("GET", f"/v1/sources/{created['id']}").json()
    runs = api.call("GET", f"/v1/sources/{created['id']}/runs", params={"count": "true"}).json()

    assert source["live"] == {
        "every_seconds": 30,
        "last_success_at": None,
        "error": "The indexer refused the search.",
    }
    assert source["progress"] is None  # a live pass is not a collection under way
    assert runs["total"] == 0


def test_source_settings_are_validated_by_the_connector(api: Api) -> None:
    bad_url = api.call(
        "POST", "/v1/sources", json={**WAZUH, "config": {**WAZUH["config"], "manager_url": "nope"}}
    )
    missing = api.call("POST", "/v1/sources", json={**WAZUH, "secrets": {"manager_password": "x"}})
    unknown = api.call("POST", "/v1/sources", json={**WAZUH, "connector": "nessus"})
    wrong_mode = api.call("POST", "/v1/sources", json={**WAZUH, "mode": "import"})

    assert bad_url.status_code == 422 and "manager_url" in bad_url.json()["detail"]
    assert missing.status_code == 422 and "indexer_password" in missing.json()["detail"]
    assert unknown.status_code == 422
    assert wrong_mode.status_code == 422 and "connect" in wrong_mode.json()["detail"]


def test_updating_listing_and_deleting_sources(api: Api) -> None:
    source = api.call("POST", "/v1/sources", json=WAZUH).json()
    updated = api.call(
        "PATCH",
        f"/v1/sources/{source['id']}",
        json={"enabled": False, "schedule": {"kind": "every", "minutes": 60}},
    )

    assert updated.status_code == 200
    assert updated.json()["enabled"] is False and updated.json()["schedule"]["minutes"] == 60
    assert [s["name"] for s in api.get("/v1/sources")["items"]] == ["Lab Wazuh"]
    assert api.call("DELETE", f"/v1/sources/{source['id']}").status_code == 204
    assert api.call("GET", f"/v1/sources/{source['id']}").status_code == 404


def test_updating_one_credential_keeps_the_others(api: Api) -> None:
    source = api.call("POST", "/v1/sources", json=WAZUH).json()

    updated = api.call(
        "PATCH",
        f"/v1/sources/{source['id']}",
        json={"secrets": {"manager_password": "rotated-secret"}},
    )

    assert updated.status_code == 200, updated.text
    with _db(api) as session:
        stored = session.scalar(select(Source.secrets_encrypted))
    assert stored is not None
    assert decrypt(stored) == {
        "manager_password": "rotated-secret",
        "indexer_password": "indexer-secret",
    }
    unknown = api.call(
        "PATCH", f"/v1/sources/{source['id']}", json={"secrets": {"api_key": "nope"}}
    )
    assert unknown.status_code == 422


def test_deleting_a_source_removes_its_findings_and_their_risk(lab: Api) -> None:
    source = lab.get("/v1/sources")["items"][0]
    assert lab.get("/v1/findings", limit=500)["items"]

    async def score() -> None:
        engine = create_async_engine(lab.url)
        async with async_sessionmaker(engine)() as session:
            await risk.recompute(session)
            await session.commit()
        await engine.dispose()

    asyncio.run(score())
    assert any(e["risk_score"] > 0 for e in lab.get("/v1/entities", limit=500)["items"])
    lab.call("DELETE", f"/v1/sources/{source['id']}")

    # What nobody reads any more should not add risk (evidence of an open incident would
    # stay; the lab has none).
    assert lab.get("/v1/findings", limit=500)["items"] == []
    assert all(e["risk_score"] == 0 for e in lab.get("/v1/entities", limit=500)["items"])


def test_connection_test_reports_an_unreachable_source(api: Api) -> None:
    source = api.call("POST", "/v1/sources", json=WAZUH).json()
    result = api.call("POST", f"/v1/sources/{source['id']}/test").json()

    assert result["ok"] is False
    assert result["code"] == "unreachable"
    assert result["supported_source_versions"] == ">=4.8,<5"
    assert result["detail"]
    assert "manager-secret" not in result["detail"]


@pytest.mark.parametrize(
    ("version", "ok", "code"),
    [
        ("4.14.9", True, "ok"),
        ("4.7.5", False, "version_unsupported"),
        ("5.0.0", False, "version_unsupported"),
    ],
)
def test_connection_test_checks_the_source_version(
    api: Api, monkeypatch: pytest.MonkeyPatch, version: str, ok: bool, code: str
) -> None:
    async def check(self: WazuhConnector) -> CheckResult:
        return CheckResult(detail=f"Wazuh server API {version}.", source_version=version)

    monkeypatch.setattr(WazuhConnector, "check", check)
    source = api.call("POST", "/v1/sources", json=WAZUH).json()

    result = api.call("POST", f"/v1/sources/{source['id']}/test").json()

    assert (result["ok"], result["code"], result["source_version"]) == (ok, code, version)
    if not ok:
        assert "Lykoi supports Wazuh >=4.8,<5" in result["detail"]


def test_connection_test_passes_on_the_connector_code(
    api: Api, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def check(self: WazuhConnector) -> CheckResult:
        raise CheckFailed("permission", "The Wazuh indexer user cannot read wazuh-alerts-4.x-*.")

    monkeypatch.setattr(WazuhConnector, "check", check)
    source = api.call("POST", "/v1/sources", json=WAZUH).json()

    result = api.call("POST", f"/v1/sources/{source['id']}/test").json()

    assert (result["ok"], result["code"]) == (False, "permission")
    assert "cannot read" in result["detail"]


def test_run_now_queues_one_collection(api: Api) -> None:
    source = api.call("POST", "/v1/sources", json=WAZUH).json()
    first = api.call("POST", f"/v1/sources/{source['id']}/runs")
    second = api.call("POST", f"/v1/sources/{source['id']}/runs")

    assert first.status_code == second.status_code == 202
    assert first.json()["id"] == second.json()["id"]
    assert first.json()["kind"] == "collect" and first.json()["status"] == "queued"
    with _db(api) as session:
        assert session.scalar(select(Job.source_id)) == uuid.UUID(source["id"])


def test_runs_are_listed_newest_first_with_what_they_did(api: Api) -> None:
    source = api.call("POST", "/v1/sources", json=WAZUH).json()
    first = api.call("POST", f"/v1/sources/{source['id']}/runs").json()
    result = {
        "records": 58,
        "skipped": 0,
        "entities": 17,
        "findings_new": 45,
        "findings_updated": 0,
        "relationships": 13,
        "resolved": 0,
    }
    with _db(api) as session:
        session.execute(
            update(Job)
            .where(Job.id == uuid.UUID(first["id"]))
            .values(status="succeeded", result=result, created_at=datetime(2026, 11, 1, tzinfo=UTC))
        )
        session.commit()
    second = api.call("POST", f"/v1/sources/{source['id']}/runs").json()

    page = api.get(f"/v1/sources/{source['id']}/runs", limit=1)
    rest = api.get(f"/v1/sources/{source['id']}/runs", limit=1, cursor=page["next_cursor"])

    assert [r["id"] for r in page["items"]] == [second["id"]]
    assert page["items"][0]["status"] == "queued" and page["items"][0]["result"] is None
    assert [r["id"] for r in rest["items"]] == [first["id"]]
    assert rest["items"][0]["result"] == result and rest["next_cursor"] is None
    assert api.call("GET", f"/v1/sources/{uuid.uuid4()}/runs").status_code == 404


# Entities and findings


def test_entities_are_listed_and_filtered(lab: Api) -> None:
    hosts = lab.get("/v1/entities", kind="host")["items"]
    found = lab.get("/v1/entities", q="noble")["items"]

    assert sorted(h["display_name"] for h in hosts) == [
        "ubuntu-lab",
        "ubuntu-noble",
        "wazuh.manager",
    ]
    assert all(h["sources"] == ["Lab Wazuh"] for h in hosts)
    assert [e["display_name"] for e in found if e["kind"] == "host"] == ["ubuntu-noble"]


def test_entity_pages_follow_the_cursor(lab: Api) -> None:
    seen: list[str] = []
    cursor = None
    while True:
        page = lab.get("/v1/entities", limit=7, **({"cursor": cursor} if cursor else {}))
        seen += [e["id"] for e in page["items"]]
        cursor = page["next_cursor"]
        if cursor is None:
            break

    assert len(seen) == len(set(seen)) == len(lab.get("/v1/entities", limit=500)["items"])
    bad = lab.call("GET", "/v1/entities", params={"cursor": "not-a-cursor"})
    assert bad.status_code == 400 and bad.headers["content-type"] == "application/problem+json"


def test_entities_carry_their_open_findings_and_facets_count_kinds(lab: Api) -> None:
    hosts = lab.get("/v1/entities", kind="host", limit=500)["items"]
    noble = next(h for h in hosts if h["display_name"] == "ubuntu-noble")
    facets = lab.get("/v1/entities/facets")
    everything = lab.get("/v1/entities", limit=500, count="true")

    assert noble["open_findings"] > 0
    assert noble["worst_severity"] == "high"  # the brute force alert, rule 40112
    assert facets["kinds"]["host"] == len(hosts)
    assert facets["total"] == everything["total"] == sum(facets["kinds"].values())
    # Identifiers match too: the service ubuntu-noble:22/tcp is found by the host's name.
    assert lab.get("/v1/entities/facets", q="ubuntu-noble")["kinds"]["host"] == 1


def test_entities_page_by_risk_and_by_last_seen(lab: Api) -> None:
    for sort in ("risk", "last_seen"):
        every = lab.get("/v1/entities", sort=sort, limit=500)["items"]
        paged: list[dict[str, Any]] = []
        cursor = None
        while True:
            params: dict[str, Any] = {"sort": sort, "limit": 7}
            if cursor:
                params["cursor"] = cursor
            page = lab.get("/v1/entities", **params)
            paged += page["items"]
            cursor = page["next_cursor"]
            if not cursor:
                break
        assert [e["id"] for e in paged] == [e["id"] for e in every], sort
    by_time = lab.get("/v1/entities", sort="last_seen", limit=500)["items"]
    assert [e["last_seen"] for e in by_time] == sorted(
        (e["last_seen"] for e in by_time), reverse=True
    )


def test_entity_detail_shows_identifiers_relationships_and_sources(lab: Api) -> None:
    noble = next(
        e
        for e in lab.get("/v1/entities", kind="host")["items"]
        if e["display_name"] == "ubuntu-noble"
    )
    detail = lab.get(f"/v1/entities/{noble['id']}")

    assert ("wazuh_agent", "wazuh-lab:002", "strong") in [
        (i["scheme"], i["value"], i["strength"]) for i in detail["identifiers"]
    ]
    kinds = {(r["kind"], r["direction"], r["entity"]["kind"]) for r in detail["relationships"]}
    assert ("has_ip", "outgoing", "ip") in kinds
    assert detail["attributes"]["os"] == "Ubuntu 24.04.5 LTS"
    assert detail["risk"] == [] and detail["risk_score"] == 0


def test_the_graph_walks_hops_and_keeps_the_worst_past_its_limit(lab: Api) -> None:
    noble = next(
        e
        for e in lab.get("/v1/entities", kind="host")["items"]
        if e["display_name"] == "ubuntu-noble"
    )
    detail = lab.get(f"/v1/entities/{noble['id']}")
    one = lab.get(f"/v1/entities/{noble['id']}/graph")

    assert one["root"] == noble["id"] and one["depth"] == 1 and not one["truncated"]
    assert {n["id"] for n in one["nodes"] if n["hop"] == 1} == {
        r["entity"]["id"] for r in detail["relationships"]
    }
    assert one["nodes"][0]["hop"] == 0

    # Some entity in the lab reaches further with a second hop.
    for entity in lab.get("/v1/entities", limit=200)["items"]:
        near = lab.get(f"/v1/entities/{entity['id']}/graph")
        two = lab.get(f"/v1/entities/{entity['id']}/graph", depth=2)
        if len(two["nodes"]) > len(near["nodes"]):
            break
    else:
        raise AssertionError("no entity in the lab has a second hop")
    ids = {n["id"] for n in two["nodes"]}
    assert {n["id"] for n in near["nodes"]} < ids
    assert max(n["hop"] for n in two["nodes"]) == 2
    assert all(e["source"] in ids and e["target"] in ids for e in two["edges"])
    assert len(two["edges"]) >= len(two["nodes"]) - 1  # every node is joined to the graph

    # Past the limit, the worst are kept and the answer says some were left out.
    limit = len(two["nodes"]) - 1
    capped = lab.get(f"/v1/entities/{entity['id']}/graph", depth=2, limit=limit)
    assert capped["truncated"] and len(capped["nodes"]) == limit
    (left_out,) = [n for n in two["nodes"] if n["id"] not in {c["id"] for c in capped["nodes"]}]
    assert left_out["hop"] == 2
    assert all(
        n["open_findings"] >= left_out["open_findings"] for n in capped["nodes"] if n["hop"] == 2
    )

    assert (
        lab.call("GET", f"/v1/entities/{noble['id']}/graph", params={"depth": 4}).status_code == 422
    )


def _state(api: Api, entity_id: str) -> dict[str, Any]:
    """What an entity looks like, to compare before a merge and after undoing it."""
    detail = api.get(f"/v1/entities/{entity_id}")
    findings = api.get(f"/v1/entities/{entity_id}/findings", limit=500)["items"]
    return {
        "id": detail["id"],
        "identifiers": sorted((i["scheme"], i["value"]) for i in detail["identifiers"]),
        "relationships": sorted(
            (r["kind"], r["direction"], r["entity"]["id"]) for r in detail["relationships"]
        ),
        "findings": sorted(f["id"] for f in findings),
    }


def test_merging_by_hand_and_undoing_restores_both_entities(lab: Api) -> None:
    hosts = {e["display_name"]: e["id"] for e in lab.get("/v1/entities", kind="host")["items"]}
    noble, other = hosts["ubuntu-noble"], hosts["ubuntu-lab"]
    before = {noble: _state(lab, noble), other: _state(lab, other)}

    merged = lab.call("POST", f"/v1/entities/{noble}/merges", json={"other_id": other})

    assert merged.status_code == 201, merged.text
    record = merged.json()
    assert (record["survivor_id"], record["merged_id"], record["reason"]) == (
        noble,
        other,
        "manual",
    )
    assert record["merged_name"] == "ubuntu-lab" and record["token_id"]
    assert lab.get(f"/v1/entities/{other}")["id"] == noble
    assert other not in [e["id"] for e in lab.get("/v1/entities", kind="host")["items"]]
    combined = _state(lab, noble)
    assert set(combined["findings"]) == set(before[noble]["findings"]) | set(
        before[other]["findings"]
    )
    assert [m["id"] for m in lab.get(f"/v1/entities/{other}/merges")] == [record["id"]]

    undone = lab.call("POST", f"/v1/entity-merges/{record['id']}/undo")

    assert undone.status_code == 200, undone.text
    assert undone.json()["undone_at"] is not None
    assert _state(lab, noble) == before[noble]
    assert _state(lab, other) == before[other]
    assert lab.call("POST", f"/v1/entity-merges/{record['id']}/undo").status_code == 409


def test_merges_that_make_no_sense_are_refused(lab: Api) -> None:
    host = lab.get("/v1/entities", kind="host")["items"][0]["id"]
    ip = lab.get("/v1/entities", kind="ip")["items"][0]["id"]

    assert lab.call("POST", f"/v1/entities/{host}/merges", json={"other_id": ip}).status_code == 409
    assert (
        lab.call("POST", f"/v1/entities/{host}/merges", json={"other_id": host}).status_code == 409
    )
    missing = str(uuid.uuid4())
    assert (
        lab.call("POST", f"/v1/entities/{missing}/merges", json={"other_id": host}).status_code
        == 404
    )
    assert lab.call("POST", f"/v1/entity-merges/{missing}/undo").status_code == 404


def test_shared_weak_identifiers_are_suggested_until_dismissed(lab: Api) -> None:
    hosts = lab.get("/v1/entities", kind="host")["items"]
    first, second = hosts[0]["id"], hosts[1]["id"]
    with _db(lab) as session:
        for entity_id in (first, second):
            session.add(
                EntityIdentifier(
                    entity_id=uuid.UUID(entity_id),
                    scheme="mac",
                    value="02:42:ac:11:00:02",
                    strength="weak",
                    first_seen=datetime(2026, 11, 1, tzinfo=UTC),
                    last_seen=datetime(2026, 11, 1, tzinfo=UTC),
                )
            )
        session.commit()

    suggestions = lab.get(f"/v1/entities/{first}/merge-suggestions")

    assert [s["entity"]["id"] for s in suggestions] == [second]
    assert suggestions[0]["shared"] == [
        {"scheme": "mac", "value": "02:42:ac:11:00:02", "strength": "weak"}
    ]
    dismissed = lab.call("POST", f"/v1/entities/{second}/merge-suggestions/{first}/dismiss")
    assert dismissed.status_code == 204
    assert lab.get(f"/v1/entities/{first}/merge-suggestions") == []
    assert lab.get(f"/v1/entities/{second}/merge-suggestions") == []


def test_findings_are_filtered_and_detailed(lab: Api) -> None:
    high = lab.get("/v1/findings", severity="high", limit=500)["items"]
    brute = next(
        f for f in high if f["title"] == "Multiple authentication failures followed by a success."
    )
    detail = lab.get(f"/v1/findings/{brute['id']}")
    for_entity = lab.get("/v1/findings", entity_id=brute["entity_ids"][0], limit=500)["items"]

    assert {f["severity"] for f in high} == {"high"}
    assert len(brute["entity_ids"]) == 3  # host, attacking IP, target user
    assert detail["ocsf"]["class_uid"] == 2004
    assert brute["id"] in [f["id"] for f in for_entity]
    assert lab.call("GET", f"/v1/findings/{uuid.uuid4()}").status_code == 404


def test_findings_of_an_entity(lab: Api) -> None:
    noble = next(
        e
        for e in lab.get("/v1/entities", kind="host")["items"]
        if e["display_name"] == "ubuntu-noble"
    )
    page = lab.get(f"/v1/entities/{noble['id']}/findings", limit=500)["items"]

    assert page and all(noble["id"] in f["entity_ids"] for f in page)
    assert [f["time"] for f in page] == sorted((f["time"] for f in page), reverse=True)


def test_the_worst_open_findings_of_an_entity_come_first_on_every_page(lab: Api) -> None:
    noble = next(
        e
        for e in lab.get("/v1/entities", kind="host")["items"]
        if e["display_name"] == "ubuntu-noble"
    )
    path = f"/v1/entities/{noble['id']}/findings"
    worst: list[dict[str, Any]] = []
    cursor = None
    while True:
        params = {"open": "true", "sort": "worst", "limit": 7, "count": "true"}
        page = lab.get(path, **params, **({"cursor": cursor} if cursor else {}))
        worst += page["items"]
        cursor = page["next_cursor"]
        if not cursor:
            break
    rank = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}
    open_ids = {
        f["id"] for f in lab.get(path, limit=500)["items"] if f["status"] in ("new", "in_progress")
    }

    assert len(worst) == page["total"] == len(open_ids) == noble["open_findings"]
    assert {f["id"] for f in worst} == open_ids
    ranks = [rank.get(f["severity"], 0) for f in worst]
    assert ranks == sorted(ranks, reverse=True) and ranks[0] > ranks[-1]


# Findings grouped by problem


def _all_groups(api: Api, **params: Any) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    cursor = None
    while True:
        page = api.get(
            "/v1/findings/groups", limit=4, **params, **({"cursor": cursor} if cursor else {})
        )
        items += page["items"]
        cursor = page["next_cursor"]
        if cursor is None:
            return items


def test_findings_are_grouped_by_cve_check_and_rule(lab: Api) -> None:
    page = lab.get("/v1/findings/groups", limit=500)
    groups = {g["key"]: g for g in page["items"]}

    cve = groups["cve:CVE-2026-85091"]
    assert cve["kind"] == "vulnerability"
    assert cve["title"] == "CVE-2026-85091"
    assert (cve["findings"], cve["entities"], cve["entities_by_kind"]) == (2, 2, {"host": 2})
    assert cve["sources"] == ["Lab Wazuh"]

    noise = groups["wazuh:rule:510"]
    assert noise["kind"] == "rule"
    assert noise["findings"] == 3 and noise["entities"] == 2

    brute = groups["wazuh:rule:40112"]
    assert brute["severity"] == "high"
    assert brute["entities"] == 1  # the host; the attacking IP and user are not "affected"

    checks = [g for g in page["items"] if g["kind"] == "check"]
    assert checks and all(g["key"].startswith("wazuh:check:") for g in checks)

    findings = lab.get("/v1/findings", limit=500)["items"]
    assert sum(g["findings"] for g in page["items"]) == len(findings)
    assert page["total"] == len(page["items"])
    assert sum(page["severity_counts"].values()) == page["total"]


def test_groups_are_worst_first_then_most_entities_and_paginate(lab: Api) -> None:
    every = lab.get("/v1/findings/groups", limit=500)["items"]
    paged = _all_groups(lab)
    order = ["unknown", "informational", "low", "medium", "high", "critical", "fatal"]
    ranks = [(order.index(g["severity"]), g["entities"]) for g in every]

    assert ranks == sorted(ranks, reverse=True)
    assert [g["key"] for g in paged] == [g["key"] for g in every]
    assert len({g["key"] for g in paged}) == len(paged)
    assert lab.call("GET", "/v1/findings/groups", params={"cursor": "nope"}).status_code == 400


def test_group_filters(lab: Api) -> None:
    high = lab.get("/v1/findings/groups", severity="high", limit=500)
    rules = lab.get("/v1/findings/groups", kind="rule", limit=500)["items"]
    search = lab.get("/v1/findings/groups", q="cve-2026-850", limit=500)["items"]
    resolved = lab.get("/v1/findings/groups", status="resolved", limit=500)
    future = lab.get("/v1/findings/groups", since="2099-01-01T00:00:00Z")
    users = lab.get("/v1/findings/groups", entity_kind="user", limit=500)["items"]

    assert high["items"] and {g["severity"] for g in high["items"]} == {"high"}
    assert high["total"] == len(high["items"]) == high["severity_counts"]["high"]
    assert sum(high["severity_counts"].values()) > high["total"]  # counts ignore severity
    assert rules and {g["kind"] for g in rules} == {"rule"}
    assert [g["key"] for g in search] == ["cve:CVE-2026-85091"]
    assert resolved["items"] == [] and resolved["total"] == 0
    assert future["items"] == []
    assert users == []  # users are targets in this lab, never affected


def test_a_problem_shows_its_description_and_findings(lab: Api) -> None:
    detail = lab.get("/v1/findings/groups/cve:CVE-2026-85091")
    findings = lab.get("/v1/findings", problem_key="cve:CVE-2026-85091")["items"]
    check = next(g for g in lab.get("/v1/findings/groups", kind="check", limit=500)["items"])

    assert detail["key"] == "cve:CVE-2026-85091" and detail["findings"] == 2
    assert detail["description"]
    assert all(r.startswith("http") for r in detail["references"])
    assert len(findings) == 2
    assert {f["problem_key"] for f in findings} == {"cve:CVE-2026-85091"}
    assert lab.get(f"/v1/findings/groups/{check['key']}")["remediation"]
    assert lab.call("GET", "/v1/findings/groups/cve:CVE-1999-0001").status_code == 404


def test_findings_name_their_entities_roles_and_source(lab: Api) -> None:
    brute = next(
        f
        for f in lab.get("/v1/findings", severity="high", limit=500)["items"]
        if f["problem_key"] == "wazuh:rule:40112"
    )

    assert brute["source_name"] == "Lab Wazuh"
    assert sorted((e["kind"], e["display_name"], e["role"]) for e in brute["entities"]) == [
        ("host", "ubuntu-noble", "affected"),
        ("ip", "203.0.113.45", "actor"),
        ("user", "ubuntu", "target"),
    ]
    assert set(brute["entity_ids"]) == {e["id"] for e in brute["entities"]}


def test_lists_give_their_total_only_when_asked(lab: Api) -> None:
    hosts = lab.get("/v1/entities", kind="host", limit=1, count="true")
    every_host = lab.get("/v1/entities", kind="host", limit=500)["items"]
    findings = lab.get("/v1/findings", severity="medium", limit=1, count="true")
    every_medium = lab.get("/v1/findings", severity="medium", limit=500)["items"]

    assert hosts["total"] == len(every_host) and len(hosts["items"]) == 1
    assert findings["total"] == len(every_medium)
    assert lab.get("/v1/entities", limit=1)["total"] is None
    for path in ("/v1/sources", "/v1/tokens", "/v1/audit"):
        assert lab.get(path, count="true")["total"] >= 1, path


# Tokens and audit


def test_tokens_are_created_shown_once_and_revoked(api: Api) -> None:
    created = api.call("POST", "/v1/tokens", json={"name": "laptop", "scopes": ["entities:read"]})
    token = created.json()
    listed = api.get("/v1/tokens")["items"]

    assert created.status_code == 201 and token["token"].startswith("lykoi_")
    assert all("token" not in t for t in listed)
    assert token["prefix"] in [t["prefix"] for t in listed]
    me = api.client.get("/v1/me", headers={"Authorization": f"Bearer {token['token']}"})
    assert me.json()["scopes"] == ["entities:read"]
    assert api.call("DELETE", f"/v1/tokens/{token['id']}").status_code == 204
    assert api.call("DELETE", f"/v1/tokens/{token['id']}").status_code == 404
    assert (
        api.client.get("/v1/me", headers={"Authorization": f"Bearer {token['token']}"}).status_code
        == 401
    )


def test_token_rules(api: Api) -> None:
    cases = [
        {"name": "x", "scopes": ["runner"]},
        {"name": "x", "scopes": ["everything"]},
        {"name": "x", "kind": "runner", "scopes": ["runner"]},
        {"name": "x", "scopes": ["runner"], "connector": "prowler"},
        {"name": "x", "scopes": ["entities:read"], "expires_at": "2000-01-01T00:00:00Z"},
    ]

    assert [api.call("POST", "/v1/tokens", json=c).status_code for c in cases] == [422] * len(cases)


def test_runner_tokens_are_created_on_the_server_and_rotated(api: Api, tmp_path: Path) -> None:
    secret = tmp_path / "runner-prowler"
    first_id, first = create_runner_token(api.url, "prowler")
    write_secret(secret, first)
    with pytest.raises(ValueError, match="connector"):
        create_runner_token(api.url, "Not A Connector")

    me = api.client.get("/v1/me", headers={"Authorization": f"Bearer {first}"}).json()
    second_id, second = create_runner_token(api.url, "prowler")
    write_secret(secret, second)
    revoked = revoke_runner_tokens(api.url, "prowler", keep=second_id)

    assert (me["kind"], me["connector"], me["scopes"]) == ("runner", "prowler", ["runner"])
    assert secret.read_text() == second + "\n"
    assert secret.stat().st_mode & 0o777 == 0o600
    assert revoked == 1
    listed = {t["id"]: t for t in api.get("/v1/tokens")["items"]}
    assert listed[str(first_id)]["revoked_at"] is not None
    assert listed[str(second_id)]["connector"] == "prowler"


def test_runners_report_whether_they_are_running(api: Api) -> None:
    # Nuclei, Prowler and Trivy can run managed scans, so they are listed before a token.
    assert [(r["connector"], r["state"]) for r in api.get("/v1/runners")] == [
        ("nuclei", "no_token"),
        ("prowler", "no_token"),
        ("trivy", "no_token"),
    ]

    _, plain = create_runner_token(api.url, "prowler")
    idle = api.get("/v1/runners")
    api.client.get("/v1/me", headers={"Authorization": f"Bearer {plain}"})
    running = api.get("/v1/runners")

    assert [(r["connector"], r["state"], r["token_name"]) for r in idle] == [
        ("nuclei", "no_token", None),
        ("prowler", "not_running", "prowler runner"),
        ("trivy", "no_token", None),
    ]
    prowler = next(r for r in running if r["connector"] == "prowler")
    assert prowler["state"] == "connected" and prowler["last_seen_at"]


def test_a_runner_says_why_its_tool_cannot_work_until_it_can(api: Api) -> None:
    """Found on a clean install: the Prowler runner showed as connected with no AWS
    credentials, and only the first scan said so."""
    _, plain = create_runner_token(api.url, "prowler")
    runner = {"Authorization": f"Bearer {plain}"}

    def prowler() -> dict[str, Any]:
        runners: list[dict[str, Any]] = api.get("/v1/runners")
        return next(r for r in runners if r["connector"] == "prowler")

    unchecked = prowler()
    said = api.client.post(
        "/v1/runner/state", headers=runner, json={"problem": "The Prowler runner has no AWS"}
    )
    failing = prowler()
    api.client.post("/v1/runner/state", headers=runner, json={"problem": None})
    fixed = prowler()

    assert said.status_code == 204
    assert (unchecked["problem"], unchecked["checked_at"]) == (None, None)
    assert failing["state"] == "connected"
    assert failing["problem"] == "The Prowler runner has no AWS" and failing["checked_at"]
    assert fixed["problem"] is None and fixed["checked_at"]
    # A person's token cannot speak for a runner.
    assert api.call("POST", "/v1/runner/state", json={"problem": None}).status_code == 403


def test_ensure_runner_token_keeps_a_valid_token_and_replaces_a_revoked_one(
    api: Api, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from lykoi.api.admin import main
    from lykoi.api.settings import get_settings

    monkeypatch.setenv("LYKOI_DATABASE_URL", api.url)
    get_settings.cache_clear()
    secret = tmp_path / "runner-token"
    ensure = ["ensure-runner-token", "trivy", "--output", str(secret)]

    assert main(ensure) == 0
    first = secret.read_text()
    assert main(ensure) == 0
    kept = secret.read_text()
    (token,) = [t for t in api.get("/v1/tokens")["items"] if t["connector"] == "trivy"]
    api.call("DELETE", f"/v1/tokens/{token['id']}")
    assert main(ensure) == 0
    get_settings.cache_clear()

    assert kept == first and secret.read_text() != first
    assert secret.stat().st_mode & 0o777 == 0o600


def test_the_audit_log_lists_calls_newest_first(api: Api) -> None:
    api.get("/v1/sources")
    api.call("GET", "/v1/entities", params={"cursor": "bad"})
    entries = api.get("/v1/audit", limit=3)["items"]

    assert [(e["route"], e["status"]) for e in entries[:2]] == [
        ("/v1/entities", 400),
        ("/v1/sources", 200),
    ]
    assert entries[0]["id"] > entries[1]["id"]
    assert {e["token_name"] for e in entries} == {"tests"}
    denied = api.get("/v1/audit", outcome="allowed", limit=50)["items"]
    assert denied and {e["outcome"] for e in denied} == {"allowed"}


# The bundled Wazuh (ADR 0020): ensure-source, enrolment commands, links to the dashboard


def _ensure(api: Api, monkeypatch: pytest.MonkeyPatch, settings: dict[str, Any]) -> int:
    import io
    import json

    from lykoi.api.admin import main
    from lykoi.api.settings import get_settings

    monkeypatch.setenv("LYKOI_DATABASE_URL", api.url)
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(settings)))
    get_settings.cache_clear()
    try:
        return main(["ensure-source", "Wazuh", "wazuh"])
    finally:
        get_settings.cache_clear()


def test_ensure_source_creates_then_updates_keeping_what_a_person_changed(
    api: Api, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    given = {"config": WAZUH["config"], "secrets": {**WAZUH["secrets"], "enrolment_password": "e"}}
    assert _ensure(api, monkeypatch, given) == 0
    (source,) = api.get("/v1/sources")["items"]
    changed = {**source["config"], "min_alert_level": 10}
    patched = api.call("PATCH", f"/v1/sources/{source['id']}", json={"config": changed})
    assert patched.status_code == 200, patched.text
    rotated = {
        "config": {"agent_address": "wazuh.example.com"},
        "secrets": {"manager_password": "n"},
    }
    assert _ensure(api, monkeypatch, rotated) == 0

    (after,) = api.get("/v1/sources")["items"]
    with _db(api) as session:
        stored = session.get(Source, uuid.UUID(after["id"]))
        assert stored is not None and stored.secrets_encrypted is not None
        secrets = decrypt(stored.secrets_encrypted)
    assert after["id"] == source["id"] and after["mode"] == "connect"
    assert after["config"]["min_alert_level"] == 10  # the person's change stays
    assert after["config"]["agent_address"] == "wazuh.example.com"
    assert secrets == {"manager_password": "n", "indexer_password": "indexer-secret",
                       "enrolment_password": "e"}  # fmt: skip
    assert "created" in capsys.readouterr().out


def test_ensure_source_never_prints_what_it_was_given(
    api: Api, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    bad = {"config": {**WAZUH["config"], "manager_url": "not a url"},
           "secrets": {"manager_password": "s3cr3t-value"}}  # fmt: skip

    assert _ensure(api, monkeypatch, bad) == 1
    printed = capsys.readouterr()
    assert "manager_url" in printed.err
    assert "s3cr3t-value" not in printed.err + printed.out and "not a url" not in printed.err
    assert api.get("/v1/sources")["items"] == []


def test_enrolment_commands_need_the_right_to_change_sources(api: Api) -> None:
    source = api.call(
        "POST",
        "/v1/sources",
        json={
            **WAZUH,
            "config": {**WAZUH["config"], "agent_version": "4.14.11", "agent_address": "w.example"},
            "secrets": {**WAZUH["secrets"], "enrolment_password": "enrol-secret"},
        },
    ).json()
    path = f"/v1/sources/{source['id']}/enrolment"
    reader = _token(api.url, ["sources:read"])

    enrolment = api.get(path)
    refused = api.client.get(path, headers={"Authorization": f"Bearer {reader}"})

    assert enrolment["commands"][0]["platform"] == "Debian or Ubuntu"
    assert "enrol-secret" in enrolment["commands"][0]["command"]
    assert refused.status_code == 403
    (wazuh,) = [c for c in api.get("/v1/connectors") if c["name"] == "wazuh"]
    assert wazuh["enrolment"] is True
    assert not any(c["enrolment"] for c in api.get("/v1/connectors") if c["name"] != "wazuh")


def test_a_source_without_agents_has_no_enrolment(api: Api) -> None:
    intel = api.call(
        "POST", "/v1/sources", json={"connector": "intel", "name": "Feeds", "mode": "connect"}
    ).json()

    assert api.call("GET", f"/v1/sources/{intel['id']}/enrolment").status_code == 404


def test_an_agent_and_its_findings_link_to_the_wazuh_dashboard(api: Api) -> None:
    config = {**WAZUH["config"], "dashboard_url": "https://wazuh-dashboard.example"}
    source = api.call("POST", "/v1/sources", json={**WAZUH, "config": config}).json()
    api.ingest_lab(source["id"])
    host = next(
        e for e in api.get("/v1/entities", kind="host", limit=50)["items"] if e["display_name"]
    )
    detail = api.get(f"/v1/entities/{host['id']}")
    (agent,) = [i["value"] for i in detail["identifiers"] if i["scheme"] == "wazuh_agent"]
    finding = api.get(f"/v1/entities/{host['id']}/findings", limit=1)["items"][0]

    (link,) = detail["external_links"]
    expected = (
        "https://wazuh-dashboard.example/app/endpoints-summary#/agents?tab=welcome"
        f"&agent={agent.split(':')[-1]}"
    )
    assert link == {"label": "See in Wazuh", "url": expected, "source_name": "Lab Wazuh"}
    assert api.get(f"/v1/findings/{finding['id']}")["external_links"] == [link]


def test_without_a_dashboard_there_is_no_link(lab: Api) -> None:
    host = lab.get("/v1/entities", kind="host", limit=1)["items"][0]

    assert lab.get(f"/v1/entities/{host['id']}")["external_links"] == []
