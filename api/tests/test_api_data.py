# SPDX-License-Identifier: AGPL-3.0-or-later
"""The built /v1 routes against a database holding the recorded Wazuh lab."""

import asyncio
import uuid
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from sqlalchemy.orm import Session

from lykoi.api.app import create_app
from lykoi.api.security import Scope, generate_token
from lykoi.api.settings import Settings
from lykoi.connectors.sdk.testing import load_recorded
from lykoi.core.db.models import ApiToken, Job, Source
from lykoi.core.ingest import ingest
from lykoi.core.resolve import merge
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
    assert "manager_url" in wazuh["config_schema"]["properties"]
    assert set(wazuh["secrets_schema"]["required"]) == {"manager_password", "indexer_password"}


def test_creating_a_source_encrypts_its_credentials(api: Api) -> None:
    response = api.call("POST", "/v1/sources", json=WAZUH)
    body = response.json()

    assert response.status_code == 201
    assert body["status"] == "unknown" and body["schedule_minutes"] == 15
    assert "secrets" not in body and "manager-secret" not in response.text
    with _db(api) as session:
        stored = session.scalar(select(Source.secrets_encrypted))
    assert stored and "manager-secret" not in stored
    assert api.call("POST", "/v1/sources", json=WAZUH).status_code == 409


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
        "PATCH", f"/v1/sources/{source['id']}", json={"enabled": False, "schedule_minutes": 60}
    )

    assert updated.status_code == 200
    assert updated.json()["enabled"] is False and updated.json()["schedule_minutes"] == 60
    assert [s["name"] for s in api.get("/v1/sources")["items"]] == ["Lab Wazuh"]
    assert api.call("DELETE", f"/v1/sources/{source['id']}").status_code == 204
    assert api.call("GET", f"/v1/sources/{source['id']}").status_code == 404


def test_deleting_a_source_keeps_its_findings(lab: Api) -> None:
    source = lab.get("/v1/sources")["items"][0]
    lab.call("DELETE", f"/v1/sources/{source['id']}")

    findings = lab.get("/v1/findings", limit=500)["items"]
    assert len(findings) == 45
    assert {f["source_id"] for f in findings} == {None}


def test_connection_test_reports_an_unreachable_source(api: Api) -> None:
    source = api.call("POST", "/v1/sources", json=WAZUH).json()
    result = api.call("POST", f"/v1/sources/{source['id']}/test").json()

    assert result["ok"] is False
    assert result["detail"]
    assert "manager-secret" not in result["detail"]


def test_run_now_queues_one_collection(api: Api) -> None:
    source = api.call("POST", "/v1/sources", json=WAZUH).json()
    first = api.call("POST", f"/v1/sources/{source['id']}/runs")
    second = api.call("POST", f"/v1/sources/{source['id']}/runs")

    assert first.status_code == second.status_code == 202
    assert first.json()["id"] == second.json()["id"]
    assert first.json()["kind"] == "collect" and first.json()["status"] == "queued"
    with _db(api) as session:
        assert session.scalar(select(Job.source_id)) == uuid.UUID(source["id"])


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


def test_a_merged_entity_answers_with_its_survivor(lab: Api) -> None:
    hosts = {e["display_name"]: e["id"] for e in lab.get("/v1/entities", kind="host")["items"]}

    async def fold() -> None:
        engine = create_async_engine(lab.url)
        async with async_sessionmaker(engine)() as session:
            await merge(
                session,
                uuid.UUID(hosts["ubuntu-noble"]),
                uuid.UUID(hosts["ubuntu-lab"]),
                reason="manual",
            )
            await session.commit()
        await engine.dispose()

    asyncio.run(fold())

    assert lab.get(f"/v1/entities/{hosts['ubuntu-lab']}")["id"] == hosts["ubuntu-noble"]
    assert hosts["ubuntu-lab"] not in [
        e["id"] for e in lab.get("/v1/entities", kind="host")["items"]
    ]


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
    source = api.call("POST", "/v1/sources", json=WAZUH).json()
    cases = [
        {"name": "x", "scopes": ["runner"]},
        {"name": "x", "scopes": ["everything"]},
        {"name": "x", "kind": "runner", "scopes": ["runner"]},
        {"name": "x", "kind": "runner", "scopes": ["entities:read"], "source_id": source["id"]},
        {"name": "x", "scopes": ["entities:read"], "expires_at": "2000-01-01T00:00:00Z"},
    ]
    runner = api.call(
        "POST",
        "/v1/tokens",
        json={"name": "r", "kind": "runner", "scopes": ["runner"], "source_id": source["id"]},
    )

    assert [api.call("POST", "/v1/tokens", json=c).status_code for c in cases] == [422] * len(cases)
    assert runner.status_code == 201 and runner.json()["source_id"] == source["id"]


def test_the_audit_log_lists_calls_newest_first(api: Api) -> None:
    api.get("/v1/sources")
    api.call("GET", "/v1/entities", params={"cursor": "bad"})
    entries = api.get("/v1/audit", limit=3)["items"]

    assert [(e["route"], e["status"]) for e in entries[:2]] == [
        ("/v1/entities", 400),
        ("/v1/sources", 200),
    ]
    assert entries[0]["id"] > entries[1]["id"]
