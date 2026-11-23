# SPDX-License-Identifier: AGPL-3.0-or-later
"""Importing results files: upload, parse in the worker, resolve what is gone (ADR 0011)."""

import asyncio
import gzip
import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, func, select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from sqlalchemy.orm import Session

from lykoi.api.app import create_app
from lykoi.api.settings import Settings
from lykoi.core.db import normalise_url
from lykoi.core.db.models import Import, ImportChunk
from lykoi.core.worker import run_once

from .conftest import MakeToken

REPORT = Path(__file__).parents[2] / "connectors/trivy/tests/fixtures/python-3.12-slim-trixie.json"
PROWLER = Path(__file__).parents[2] / "connectors/prowler/tests/fixtures/kubernetes-kind.ocsf.json"

WAZUH = {
    "manager_url": "https://wazuh.example:55000",
    "indexer_url": "https://wazuh.example:9200",
    "manager_username": "lykoi",
    "indexer_username": "lykoi",
}


def report(**changes: Any) -> dict[str, Any]:
    data: dict[str, Any] = json.loads(REPORT.read_text())
    data.update(changes)
    return data


def work(url: str) -> int:
    """Run the worker until it has nothing left; returns how many jobs ran."""

    async def _go() -> int:
        engine = create_async_engine(normalise_url(url))
        factory = async_sessionmaker(engine, expire_on_commit=False)
        ran = 0
        while await run_once(factory, "test"):
            ran += 1
        async with factory() as session:
            left = await session.scalar(select(func.count()).select_from(ImportChunk))
        await engine.dispose()
        assert left == 0, "chunks must be deleted once an import finishes"
        return ran

    return asyncio.run(_go())


class Api:
    def __init__(self, client: TestClient, token: str, url: str) -> None:
        self.client, self.url = client, url
        self.headers = {"Authorization": f"Bearer {token}"}

    def source(self, connector: str = "trivy", mode: str = "import") -> str:
        response = self.client.post(
            "/v1/sources",
            json={
                "connector": connector,
                "name": f"{connector} {mode}",
                "mode": mode,
                "config": WAZUH if connector == "wazuh" else {},
                "secrets": {"manager_password": "x", "indexer_password": "x"}
                if connector == "wazuh"
                else None,
            },
            headers=self.headers,
        )
        assert response.status_code == 201, response.text
        return str(response.json()["id"])

    def upload(self, source: str, content: bytes, name: str = "report.json") -> Any:
        return self.client.post(
            f"/v1/sources/{source}/imports",
            files={"file": (name, content, "application/json")},
            headers=self.headers,
        )

    def imported(self, source: str, content: bytes) -> dict[str, Any]:
        response = self.upload(source, content)
        assert response.status_code == 202, response.text
        assert response.json()["status"] == "received"
        work(self.url)
        done = self.client.get(f"/v1/imports/{response.json()['id']}", headers=self.headers)
        return dict(done.json())

    def open_findings(self, source: str) -> int:
        page = self.client.get(
            "/v1/findings",
            params={"source_id": source, "status": "new", "count": "true", "limit": 1},
            headers=self.headers,
        ).json()
        return int(page["total"])


@pytest.fixture
def api(fresh_database_url: str, make_token: MakeToken) -> Iterator[Api]:
    settings = Settings(database_url=fresh_database_url, import_max_bytes=1024 * 1024)
    with TestClient(create_app(settings)) as client:
        token = make_token(
            "sources:read",
            "sources:write",
            "findings:read",
            "entities:read",
            "posture:read",
            "incidents:read",
        )
        yield Api(client, token, fresh_database_url)


@pytest.fixture
def make_token(fresh_database_url: str) -> Iterator[MakeToken]:
    from sqlalchemy import create_engine
    from sqlalchemy.orm import Session

    from lykoi.api.security import generate_token
    from lykoi.core.db.models import ApiToken

    engine = create_engine(fresh_database_url)

    def _make(*scopes: str) -> str:
        token = generate_token()
        with Session(engine) as session:
            session.add(
                ApiToken(
                    name="test",
                    kind="user",
                    token_hash=token.digest,
                    prefix=token.prefix,
                    scopes=list(scopes),
                )
            )
            session.commit()
        return token.plain

    yield _make
    engine.dispose()


def test_a_trivy_report_becomes_an_image_and_its_findings(api: Api) -> None:
    source = api.source()

    done = api.imported(source, REPORT.read_bytes())

    assert done["status"] == "done" and done["records"] == 31
    assert done["filename"] == "report.json" and len(done["sha256"]) == 64
    assert api.open_findings(source) == 30
    images = api.client.get(
        "/v1/entities", params={"kind": "container_image"}, headers=api.headers
    ).json()["items"]
    assert [i["display_name"] for i in images] == ["python:3.12-slim-trixie"]
    (run,) = api.client.get(f"/v1/sources/{source}/runs", headers=api.headers).json()["items"]
    assert run["kind"] == "import" and run["result"]["findings_new"] == 30


def test_gzip_is_accepted(api: Api) -> None:
    source = api.source()

    done = api.imported(source, gzip.compress(REPORT.read_bytes()))

    assert done["status"] == "done" and api.open_findings(source) == 30


def test_a_new_report_resolves_what_it_no_longer_lists_on_that_image_only(api: Api) -> None:
    source = api.source()
    api.imported(source, REPORT.read_bytes())
    other = report(ArtifactName="python:3.13-slim@sha256:" + "a" * 64, Metadata={})
    api.imported(source, json.dumps(other).encode())
    assert api.open_findings(source) == 60

    fixed = report()
    fixed["Results"][1]["Vulnerabilities"] = []  # pip upgraded in the first image
    done = api.imported(source, json.dumps(fixed).encode())

    assert done["status"] == "done"
    assert api.open_findings(source) == 60 - 6
    (latest, *_) = api.client.get(f"/v1/sources/{source}/runs", headers=api.headers).json()["items"]
    assert latest["result"]["resolved"] == 6


def test_a_file_that_is_not_a_report_fails_and_says_why(api: Api) -> None:
    source = api.source()

    done = api.imported(source, b'{"hello": "<script>alert(1)</script>"}')

    assert done["status"] == "failed"
    assert "not a Trivy JSON report" in done["error"]
    detail = api.client.get(f"/v1/sources/{source}", headers=api.headers).json()
    assert detail["status"] == "error"


def test_a_gzip_bomb_is_stopped(api: Api, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LYKOI_IMPORT_MAX_EXPANDED_BYTES", str(2 * 1024 * 1024))
    source = api.source()

    done = api.imported(source, gzip.compress(b" " * (8 * 1024 * 1024)))

    assert done["status"] == "failed" and "expands to more than 2 MiB" in done["error"]


def test_files_too_large_empty_or_for_the_wrong_source_are_refused(api: Api) -> None:
    source = api.source()
    connect = api.source("wazuh", "connect")

    too_large = api.upload(source, b" " * (2 * 1024 * 1024))
    empty = api.upload(source, b"")
    wrong = api.upload(connect, REPORT.read_bytes())

    assert too_large.status_code == 413
    assert "LYKOI_IMPORT_MAX_BYTES" in too_large.json()["detail"]
    assert empty.status_code == 422
    assert wrong.status_code == 409
    engine = create_engine(api.url)
    with Session(engine) as session:
        assert session.scalar(select(func.count()).select_from(Import)) == 0
        assert session.scalar(select(func.count()).select_from(ImportChunk)) == 0
    engine.dispose()


def test_a_lost_file_fails_the_import(api: Api) -> None:
    from sqlalchemy import delete

    source = api.source()
    response = api.upload(source, REPORT.read_bytes())
    engine = create_engine(api.url)
    with Session(engine) as session:  # what a database crash does to an unlogged table
        session.execute(delete(ImportChunk))
        session.commit()
    engine.dispose()

    work(api.url)
    done = api.client.get(f"/v1/imports/{response.json()['id']}", headers=api.headers).json()

    assert done["status"] == "failed" and "Upload it again" in done["error"]


def test_a_finding_on_an_account_and_its_resource_counts_once_in_posture(api: Api) -> None:
    source = api.source("prowler")
    api.imported(source, PROWLER.read_bytes())
    cloud = next(
        d
        for d in api.client.get("/v1/posture", headers=api.headers).json()["domains"]
        if d["domain"] == "cloud"
    )

    assert sum(cloud["open_findings"].values()) == api.open_findings(source) == 48


def test_a_prowler_pass_resolves_its_fail_and_a_new_fail_reopens_it(api: Api) -> None:
    source = api.source("prowler")
    results: list[dict[str, Any]] = json.loads(PROWLER.read_text())
    assert api.imported(source, PROWLER.read_bytes())["status"] == "done"
    assert api.open_findings(source) == 48

    # The privileged pod is fixed: the next scan reports that check as PASS.
    fixed = [dict(r) for r in results]
    target = next(
        r
        for r in fixed
        if r["metadata"]["event_code"] == "core_minimize_privileged_containers"
        and r["resources"][0].get("namespace") == "shop"
    )
    target["status_code"] = "PASS"
    filtered = [target]  # a filtered scan: one check only, nothing else is touched
    api.imported(source, json.dumps(filtered).encode())
    assert api.open_findings(source) == 47
    # A fixed check no longer reads as failed: it takes the check's own name.
    resolved = api.client.get(
        "/v1/findings", params={"source_id": source, "status": "resolved"}, headers=api.headers
    ).json()["items"]
    assert [f["title"] for f in resolved] == [target["finding_info"]["title"]]
    groups = api.client.get(
        "/v1/findings/groups", params={"status": "resolved"}, headers=api.headers
    ).json()["items"]
    assert [g["title"] for g in groups] == [target["finding_info"]["title"]]

    target["status_code"] = "FAIL"
    api.imported(source, json.dumps(filtered).encode())
    assert api.open_findings(source) == 48
    reopened = api.client.get(
        "/v1/findings", params={"source_id": source, "status": "new"}, headers=api.headers
    ).json()["items"]
    assert f"Failed: {target['finding_info']['title']}" in [f["title"] for f in reopened]
    clusters = api.client.get(
        "/v1/entities", params={"kind": "cloud_account"}, headers=api.headers
    ).json()["items"]
    assert [c["display_name"] for c in clusters] == ["kind-lykoi-prowler"]


def test_an_aws_report_draws_identity_three_hops_from_the_account(api: Api) -> None:
    """ADR 0015 end to end: account → user → can_assume role → has_policy, through the API."""
    report = Path(__file__).parents[2] / "connectors/prowler/tests/fixtures/aws-account.ocsf.json"
    source = api.source("prowler")
    assert api.imported(source, report.read_bytes())["status"] == "done"

    def get(path: str, **params: Any) -> Any:
        response = api.client.get(path, params=params, headers=api.headers)
        assert response.status_code == 200, response.text
        return response.json()

    (account,) = get("/v1/entities", kind="cloud_account")["items"]
    graph = get(f"/v1/entities/{account['id']}/graph", depth=3, limit=300)
    names = {n["id"]: n["display_name"] for n in graph["nodes"]}
    edges = {(names[e["source"]], e["kind"], names[e["target"]]) for e in graph["edges"]}
    hops = {n["display_name"]: n["hop"] for n in graph["nodes"]}

    assert ("example-user-1", "can_assume", "example-role-2") in edges
    assert ("example-role-2", "has_policy", "SecurityAudit") in edges
    assert ("example-user-2", "member_of", "example-group-1") in edges
    assert hops["example-user-1"] == 1 and hops["example-role-2"] == 1
    # AWS-managed policies belong to no account: they are reached through who holds them.
    assert hops["SecurityAudit"] == 2
    kinds = {n["kind"] for n in graph["nodes"]}
    assert {"cloud_account", "user", "group", "role", "policy"} <= kinds


def test_a_pods_image_and_trivys_scan_of_it_are_one_image(api: Api) -> None:
    """ADR 0015: a pod names its image by tag; Trivy's report of it brings the digest and
    adopts that placeholder, so the pod's workload reaches the image's vulnerabilities."""
    results: list[dict[str, Any]] = json.loads(PROWLER.read_text())
    pod = next(
        r
        for r in results
        if (r["resources"][0].get("data") or {}).get("metadata", {}).get("containers")
    )
    pod = json.loads(json.dumps(pod))
    containers = pod["resources"][0]["data"]["metadata"]["containers"]
    for container in containers.values():
        container["image"] = "python:3.12-slim-trixie"
    assert api.imported(api.source("prowler"), json.dumps([pod]).encode())["status"] == "done"

    trivy = (
        Path(__file__).parents[2] / "connectors/trivy/tests/fixtures/python-3.12-slim-trixie.json"
    )
    assert api.imported(api.source("trivy"), trivy.read_bytes())["status"] == "done"

    def get(path: str, **params: Any) -> Any:
        response = api.client.get(path, params=params, headers=api.headers)
        assert response.status_code == 200, response.text
        return response.json()

    (image,) = get("/v1/entities", kind="container_image")["items"]
    detail = get(f"/v1/entities/{image['id']}")
    schemes = {i["scheme"] for i in detail["identifiers"]}
    assert {"image_digest", "image_name"} <= schemes  # the placeholder was adopted
    assert {(r["kind"], r["direction"], r["entity"]["kind"]) for r in detail["relationships"]} >= {
        ("runs_image", "incoming", "workload")
    }
    assert image["open_findings"] > 0  # Trivy's vulnerabilities, on the image the pod runs


def test_a_nuclei_scan_draws_the_web_layer_and_a_later_scan_resolves_it(api: Api) -> None:
    """ADR 0016: a scan names the web app it reached; a later scan that still names it
    but no longer reports a problem resolves that problem."""
    scan = Path(__file__).parents[2] / "connectors/nuclei/tests/fixtures/juice-shop.jsonl"
    source = api.source("nuclei")
    assert api.imported(source, scan.read_bytes())["status"] == "done"
    assert api.open_findings(source) == 1  # the exposed Prometheus metrics

    def get(path: str, **params: Any) -> Any:
        response = api.client.get(path, params=params, headers=api.headers)
        assert response.status_code == 200, response.text
        return response.json()

    (app,) = get("/v1/entities", kind="web_app")["items"]
    graph = get(f"/v1/entities/{app['id']}/graph", depth=3)
    kinds = {(e["kind"]) for e in graph["edges"]}
    assert kinds == {"served_by", "has_ip", "resolves_to"}
    assert {n["kind"] for n in graph["nodes"]} == {"web_app", "service", "ip", "domain"}

    fixed = [line for line in scan.read_text().splitlines() if "prometheus-metrics" not in line]
    api.imported(source, ("\n".join(fixed) + "\n").encode())
    assert api.open_findings(source) == 0


def test_a_cve_problem_says_whether_it_is_exploited(api: Api) -> None:
    """ADR 0017: KEV and EPSS facts show on the CVE's problem."""
    from datetime import UTC, date, datetime

    from lykoi.core.db.models import CveIntel

    source = api.source("trivy")
    assert api.imported(source, REPORT.read_bytes())["status"] == "done"
    groups = api.client.get(
        "/v1/findings/groups", params={"kind": "vulnerability", "limit": 200}, headers=api.headers
    ).json()["items"]
    cve = next(g["key"][4:] for g in groups if g["key"].startswith("cve:"))
    feed = api.source("intel", mode="connect")
    engine = create_engine(normalise_url(api.url))
    with Session(engine) as session:
        session.add(
            CveIntel(
                cve=cve,
                source_id=feed,
                kev=True,
                kev_added=date(2026, 11, 1),
                ransomware=False,
                epss=0.42,
                epss_percentile=0.97,
                collected_at=datetime.now(UTC),
            )
        )
        session.commit()
    engine.dispose()

    detail = api.client.get(f"/v1/findings/groups/cve:{cve}", headers=api.headers).json()
    assert detail["exploitation"] == {
        "kev": True,
        "kev_added": "2026-11-01",
        "ransomware": False,
        "epss": 0.42,
        "epss_percentile": 0.97,
    }
    others = api.client.get(
        "/v1/findings/groups", params={"kind": "vulnerability", "limit": 200}, headers=api.headers
    ).json()["items"]
    assert all(g["exploitation"] is None for g in others if g["key"] != f"cve:{cve}")


def test_an_intelligence_sources_runs_list_with_what_they_read(api: Api) -> None:
    """A feed's run reports CVEs, indicators and matches, not findings (ADR 0017)."""
    from datetime import UTC, datetime

    from lykoi.core.db.models import Job

    feed = api.source("intel", mode="connect")
    engine = create_engine(normalise_url(api.url))
    with Session(engine) as session:
        now = datetime.now(UTC)
        session.add(
            Job(
                source_id=feed,
                kind="collect",
                status="succeeded",
                started_at=now,
                finished_at=now,
                result={
                    "records": 1880,
                    "skipped": 0,
                    "indicators": 0,
                    "cves": 411399,
                    "matches": 0,
                    "resolved": 0,
                },
            )
        )
        session.commit()
    engine.dispose()

    response = api.client.get(f"/v1/sources/{feed}/runs", headers=api.headers)
    assert response.status_code == 200, response.text
    assert response.json()["items"][0]["result"]["cves"] == 411399


def test_a_source_says_how_far_its_scans_got(api: Api) -> None:
    """A round of jobs reports what finished, what runs and about how long is left, from
    how long the same jobs took last time."""
    from datetime import UTC, datetime, timedelta

    from lykoi.core.db.models import Job

    source = api.source("prowler", mode="import")
    now = datetime.now(UTC)
    first, whole = {"regions": ["us-east-1"]}, {"regions": None}

    def job(params: dict[str, Any], status: str, created: timedelta, **times: Any) -> Job:
        return Job(
            source_id=source,
            kind="run",
            status=status,
            params=params,
            created_at=now - created,
            **times,
        )

    engine = create_engine(normalise_url(api.url))
    with Session(engine) as session:
        session.add_all(
            [
                # Yesterday: the first look took 2 minutes, the whole account 5.
                job(
                    first,
                    "succeeded",
                    timedelta(days=1),
                    started_at=now - timedelta(days=1),
                    finished_at=now - timedelta(days=1) + timedelta(minutes=2),
                ),
                job(
                    whole,
                    "succeeded",
                    timedelta(days=1),
                    started_at=now - timedelta(days=1),
                    finished_at=now - timedelta(days=1) + timedelta(minutes=5),
                ),
                # Now: the first look is done, the whole account has run for one minute.
                job(
                    first,
                    "succeeded",
                    timedelta(minutes=3),
                    started_at=now - timedelta(minutes=3),
                    finished_at=now - timedelta(minutes=1),
                ),
                job(whole, "running", timedelta(minutes=3), started_at=now - timedelta(minutes=1)),
            ]
        )
        session.commit()

    progress = api.client.get(f"/v1/sources/{source}", headers=api.headers).json()["progress"]
    assert {k: progress[k] for k in ("done", "running", "waiting", "total")} == {
        "done": 1,
        "running": 1,
        "waiting": 0,
        "total": 2,
    }
    assert 230 <= progress["seconds_left"] <= 245  # about 4 of the 5 minutes left

    with Session(engine) as session:
        session.add(job({"regions": ["eu-west-1"]}, "queued", timedelta(seconds=10)))
        session.commit()
    engine.dispose()
    listed = api.client.get("/v1/sources", headers=api.headers).json()["items"]
    mine = next(s for s in listed if s["id"] == source)["progress"]
    assert mine["waiting"] == 1 and mine["total"] == 3
    assert mine["seconds_left"] is None  # a job never seen before: no guess
    others = [s for s in listed if s["id"] != source]
    assert all(s["progress"] is None for s in others)


def test_a_path_incident_shows_its_path_and_why_it_resolved(api: Api) -> None:
    """Graph rules store the path that matched (ADR 0015) and resolve when it is gone."""
    from datetime import UTC, datetime

    from lykoi.core.db.models import Incident

    now = datetime.now(UTC)
    engine = create_engine(normalise_url(api.url))
    with Session(engine) as session:
        incident = Incident(
            title="Administrator rights without MFA: dev",
            severity_id=5,
            rule_id="lykoi.admin-without-mfa",
            dedup_key="admin-without-mfa:x",
            first_seen=now,
            last_seen=now,
            status="resolved",
            resolved_at=now,
            resolved_by={"kind": "path", "detail": "The path no longer exists."},
            explanation={
                "rule": {
                    "id": "lykoi.admin-without-mfa",
                    "name": "Administrator rights without MFA",
                    "description": "An account without MFA reaches administrator rights.",
                },
                "also_matched": [],
                "window": {"start": now.isoformat(), "end": now.isoformat()},
                "conditions": [],
                "entities": [],
                "path": [
                    {"from": "dev", "relationship": "member of", "to": "Admins"},
                    {"from": "Admins", "relationship": "has policy", "to": "AdministratorAccess"},
                ],
                "next_steps": ["Turn on MFA for the account."],
            },
        )
        session.add(incident)
        session.commit()
        incident_id = incident.id
    engine.dispose()

    headers = api.headers
    listed = api.client.get("/v1/incidents", params={"status": "resolved"}, headers=headers)
    assert listed.status_code == 200, listed.text
    detail = api.client.get(f"/v1/incidents/{incident_id}", headers=headers).json()
    assert detail["resolved_by"]["kind"] == "path"
    assert detail["explanation"]["path"][0] == {
        "from": "dev",
        "relationship": "member of",
        "to": "Admins",
    }
