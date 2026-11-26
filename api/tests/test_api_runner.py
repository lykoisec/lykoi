# SPDX-License-Identifier: AGPL-3.0-or-later
"""Managed runs end to end: queue, claim, heartbeat, push or fail, parse (ADR 0013)."""

import asyncio
import json
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select, update
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from sqlalchemy.orm import Session

from lykoi.api.app import create_app
from lykoi.api.security import generate_token
from lykoi.api.settings import Settings
from lykoi.core import jobs
from lykoi.core.db import normalise_url
from lykoi.core.db.models import ApiToken, Job, ScanWindow
from lykoi.core.worker import run_once

REPORT = Path(__file__).parents[2] / "connectors/trivy/tests/fixtures/python-3.12-slim-trixie.json"
IMAGES = ["python:3.12-slim-trixie", "nginx:1.27"]


class Lab:
    def __init__(self, client: TestClient, url: str) -> None:
        self.client, self.url = client, url
        self.engine = create_engine(url)
        self.person = self.token("user", None, "sources:read", "sources:write", "findings:read")
        self.trivy = self.token("runner", "trivy", "runner")
        self.prowler = self.token("runner", "prowler", "runner")

    def token(self, kind: str, connector: str | None, *scopes: str) -> dict[str, str]:
        token = generate_token()
        with Session(self.engine) as session:
            session.add(
                ApiToken(
                    name=f"{connector or 'person'} {kind}",
                    kind=kind,
                    token_hash=token.digest,
                    prefix=token.prefix,
                    scopes=list(scopes),
                    connector=connector,
                )
            )
            session.commit()
        return {"Authorization": f"Bearer {token.plain}"}

    def call(self, method: str, path: str, who: dict[str, str], **kwargs: Any) -> Any:
        return self.client.request(method, path, headers=who, **kwargs)

    def managed(self, images: list[str]) -> Any:
        return self.call(
            "POST",
            "/v1/sources",
            self.person,
            json={
                "connector": "trivy",
                "name": "Images",
                "mode": "managed",
                "config": {"images": images},
            },
        )

    def claim(self, who: dict[str, str]) -> Any:
        return self.call("POST", "/v1/runner/jobs/next", who)

    def work(self) -> None:
        async def _go() -> None:
            engine = create_async_engine(normalise_url(self.url))
            factory = async_sessionmaker(engine, expire_on_commit=False)
            while await run_once(factory, "test-worker"):
                pass
            await engine.dispose()

        asyncio.run(_go())


@pytest.fixture
def lab(fresh_database_url: str) -> Iterator[Lab]:
    with TestClient(create_app(Settings(database_url=fresh_database_url))) as client:
        made = Lab(client, fresh_database_url)
        yield made
        made.engine.dispose()


def test_a_managed_source_needs_valid_targets(lab: Lab) -> None:
    assert lab.managed([]).status_code == 422
    assert lab.managed(["--help"]).status_code == 422
    created = lab.managed(IMAGES)
    assert created.status_code == 201
    # A managed scan runs every night unless asked otherwise.
    assert created.json()["schedule"] == {
        "kind": "at",
        "time": "03:00",
        "days": ["mon", "tue", "wed", "thu", "fri", "sat", "sun"],
        "timezone": "UTC",
    }


def test_run_now_queues_one_run_per_image_and_runners_take_only_their_own(lab: Lab) -> None:
    source = lab.managed(IMAGES).json()["id"]

    first = lab.call("POST", f"/v1/sources/{source}/runs", lab.person)
    again = lab.call("POST", f"/v1/sources/{source}/runs", lab.person)

    assert first.status_code == 202 and again.json()["id"] == first.json()["id"]
    assert lab.claim(lab.prowler).status_code == 204  # not its connector
    claimed = [lab.claim(lab.trivy).json() for _ in IMAGES]
    assert sorted(c["params"]["image"] for c in claimed) == sorted(IMAGES)
    assert all(c["kind"] == "run" and c["status"] == "running" for c in claimed)
    assert lab.claim(lab.trivy).status_code == 204
    # A person's token is not a runner's, and a runner cannot touch another's jobs.
    assert lab.claim(lab.person).status_code == 403
    job = claimed[0]["id"]
    beat = lab.call(
        "POST", f"/v1/runner/jobs/{job}/status", lab.prowler, json={"status": "running"}
    )
    assert beat.status_code == 404


def test_a_pushed_report_is_parsed_under_the_same_run(lab: Lab) -> None:
    source = lab.managed(IMAGES[:1]).json()["id"]
    lab.call("POST", f"/v1/sources/{source}/runs", lab.person)
    job = lab.claim(lab.trivy).json()["id"]

    beat = lab.call("POST", f"/v1/runner/jobs/{job}/status", lab.trivy, json={"status": "running"})
    pushed = lab.call(
        "POST",
        f"/v1/runner/jobs/{job}/results",
        lab.trivy,
        files={"file": ("report.json", REPORT.read_bytes(), "application/json")},
    )
    late = lab.call("POST", f"/v1/runner/jobs/{job}/status", lab.trivy, json={"status": "running"})
    lab.work()

    assert beat.status_code == 204 and pushed.status_code == 202 and late.status_code == 404
    (run,) = lab.call("GET", f"/v1/sources/{source}/runs", lab.person).json()["items"]
    assert run["id"] == job and run["kind"] == "run" and run["status"] == "succeeded"
    assert run["result"]["findings_new"] == 30 and run["attempts"] == 1
    imported = lab.call("GET", f"/v1/imports/{pushed.json()['id']}", lab.person).json()
    assert imported["status"] == "done"
    assert lab.call("GET", f"/v1/sources/{source}", lab.person).json()["status"] == "ok"


def test_a_failed_scan_says_why_on_the_source(lab: Lab) -> None:
    source = lab.managed(IMAGES[1:]).json()["id"]
    lab.call("POST", f"/v1/sources/{source}/runs", lab.person)
    job = lab.claim(lab.trivy).json()["id"]

    failed = lab.call(
        "POST",
        f"/v1/runner/jobs/{job}/status",
        lab.trivy,
        json={"status": "failed", "error": "unable to find the image <script>"},
    )

    assert failed.status_code == 204
    (run,) = lab.call("GET", f"/v1/sources/{source}/runs", lab.person).json()["items"]
    assert run["status"] == "failed" and "unable to find the image <script>" in run["error"]
    detail = lab.call("GET", f"/v1/sources/{source}", lab.person).json()
    assert detail["status"] == "error" and "unable to find the image" in detail["status_detail"]


def test_a_run_whose_runner_vanished_goes_back_to_the_queue(lab: Lab) -> None:
    source = lab.managed(IMAGES[:1]).json()["id"]
    lab.call("POST", f"/v1/sources/{source}/runs", lab.person)
    job = lab.claim(lab.trivy).json()["id"]
    with Session(lab.engine) as session:
        session.execute(
            update(Job)
            .where(Job.id == job)
            .values(locked_until=datetime.now(UTC) - timedelta(minutes=1))
        )
        session.commit()

    lab.work()  # the worker's loop recovers stale jobs

    again = lab.claim(lab.trivy).json()
    assert again["id"] == job and again["attempts"] == 2


def test_due_managed_sources_are_scheduled_and_disabled_ones_are_not(lab: Lab) -> None:
    active = lab.managed(IMAGES).json()["id"]
    paused = lab.call(
        "POST",
        "/v1/sources",
        lab.person,
        json={
            "connector": "trivy",
            "name": "Paused",
            "mode": "managed",
            "config": {"images": ["redis:7"]},
        },
    ).json()["id"]
    lab.call("PATCH", f"/v1/sources/{paused}", lab.person, json={"enabled": False})

    async def schedule() -> int:
        engine = create_async_engine(normalise_url(lab.url))
        async with async_sessionmaker(engine)() as session:
            queued = await jobs.schedule_due(session)
        await engine.dispose()
        return queued

    assert asyncio.run(schedule()) == 2
    assert asyncio.run(schedule()) == 0  # already queued
    images = {lab.claim(lab.trivy).json()["params"]["image"] for _ in range(2)}
    assert images == set(IMAGES) and lab.claim(lab.trivy).status_code == 204
    runs = lab.call("GET", f"/v1/sources/{active}/runs", lab.person).json()["items"]
    assert len(runs) == 2
    assert json.dumps(runs).count("redis") == 0


def test_a_runner_asking_for_work_is_audited_only_when_it_gets_some(lab: Lab) -> None:
    """Empty polls every few seconds would be most of the audit log and say nothing."""
    from lykoi.core.db.models import AuditEntry

    def polls() -> list[int]:
        with Session(lab.engine) as session:
            return [
                e.status
                for e in session.query(AuditEntry).filter(
                    AuditEntry.route == "/v1/runner/jobs/next"
                )
            ]

    for _ in range(5):
        assert lab.claim(lab.trivy).status_code == 204
    assert polls() == []

    source = lab.managed(IMAGES[:1]).json()["id"]
    lab.call("POST", f"/v1/sources/{source}/runs", lab.person)
    assert lab.claim(lab.trivy).status_code == 200
    assert lab.claim(lab.person).status_code == 403  # a refusal is always recorded
    assert sorted(polls()) == [200, 403]


def test_a_run_records_where_it_scans_from_with_the_addresses_behind_nat(lab: Lab) -> None:
    """ADR 0022: the runner's own address, and those the source names for NAT."""
    nuclei = lab.token("runner", "nuclei", "runner")
    source = lab.call(
        "POST",
        "/v1/sources",
        lab.person,
        json={
            "connector": "nuclei",
            "name": "Web",
            "mode": "managed",
            "config": {"targets": ["http://172.23.0.11"], "scanner_addresses": ["198.51.100.7"]},
        },
    ).json()
    lab.call("POST", f"/v1/sources/{source['id']}/runs", lab.person)
    job = lab.claim(nuclei).json()

    bad = lab.call(
        "POST",
        f"/v1/runner/jobs/{job['id']}/status",
        nuclei,
        json={"status": "running", "addresses": ["not-an-address"]},
    )
    ok = lab.call(
        "POST",
        f"/v1/runner/jobs/{job['id']}/status",
        nuclei,
        json={"status": "running", "addresses": ["172.23.0.10"]},
    )
    again = lab.call(  # every beat may repeat them
        "POST",
        f"/v1/runner/jobs/{job['id']}/status",
        nuclei,
        json={"status": "running", "addresses": ["172.23.0.10"]},
    )

    assert bad.status_code == 422
    assert ok.status_code == 204 and again.status_code == 204
    with Session(lab.engine) as session:
        windows = session.scalars(select(ScanWindow.address).order_by(ScanWindow.address)).all()
    assert windows == ["172.23.0.10", "198.51.100.7"]
