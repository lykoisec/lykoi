# SPDX-License-Identifier: AGPL-3.0-or-later
"""Problem keys (ADR 0009): the rules, golden keys for recorded sources, and recompute.

Golden files hold the problem key of every finding in a recorded source. When the
rules change on purpose, regenerate them and review the diff:

    LYKOI_UPDATE_GOLDEN=1 uv run pytest core/tests/test_core_problems.py
"""

import asyncio
import json
import os
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import create_engine, text, update
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from lykoi.connectors.sdk import FileSource
from lykoi.connectors.sdk.testing import load_recorded
from lykoi.core import connectors
from lykoi.core.db.migrate import downgrade, upgrade
from lykoi.core.db.models import Finding, Source
from lykoi.core.ingest import ingest
from lykoi.core.problems import kind_of, problem_of, recompute

ROOT = Path(__file__).resolve().parents[2]
GOLDEN = Path(__file__).resolve().parent / "golden"
RECORDED = {
    "wazuh-lab-4.14.9": (
        "wazuh",
        ROOT / "connectors" / "wazuh" / "tests" / "fixtures" / "lab-4.14.9.jsonl",
        {
            "manager_url": "https://wazuh.example:55000",
            "indexer_url": "https://wazuh.example:9200",
            "manager_username": "reader",
            "indexer_username": "reader",
            "instance": "wazuh-lab",
        },
        {"manager_password": "x", "indexer_password": "y"},
    ),
    "prowler-aws-account": (
        "prowler",
        ROOT / "connectors" / "prowler" / "tests" / "fixtures" / "aws-account.ocsf.json",
        {},
        None,
    ),
    "prowler-kubernetes-kind": (
        "prowler",
        ROOT / "connectors" / "prowler" / "tests" / "fixtures" / "kubernetes-kind.ocsf.json",
        {},
        None,
    ),
    "nuclei-juice-shop": (
        "nuclei",
        ROOT / "connectors" / "nuclei" / "tests" / "fixtures" / "juice-shop.jsonl",
        {},
        None,
    ),
    "trivy-python-3.12-slim-trixie": (
        "trivy",
        ROOT / "connectors" / "trivy" / "tests" / "fixtures" / "python-3.12-slim-trixie.json",
        {},
        None,
    ),
}


def _connector(name: str) -> Any:
    connector, _, settings, secrets = RECORDED[name]
    cls = connectors.get(connector)
    assert cls is not None
    return cls.build(settings, secrets)


NOW = datetime(2026, 11, 19, 12, 0, tzinfo=UTC)

VULNERABILITY: dict[str, Any] = {
    "finding_info": {"uid": "vuln:001:CVE-2024-6387:openssh:9.6", "title": "openssh 9.6"},
    "vulnerabilities": [{"cve": {"uid": "cve-2024-6387"}}],
}
CHECK: dict[str, Any] = {
    "finding_info": {"uid": "sca:001:cis:28500", "title": "Ensure SSH root login is disabled"},
    "compliance": {"checks": [{"uid": "28500", "standards": ["cis_ubuntu24-04"]}]},
}
CHECK_WITHOUT_STANDARD: dict[str, Any] = {
    "finding_info": {"uid": "c-1", "title": "Bucket is public"},
    "compliance": {"checks": [{"uid": "s3_bucket_public"}]},
}
RULE: dict[str, Any] = {
    "finding_info": {
        "uid": "alert:1",
        "title": "sshd: authentication success.",
        "analytic": {"uid": "5715", "name": "sshd: authentication success.", "type_id": 1},
    }
}
OTHER: dict[str, Any] = {"finding_info": {"uid": "x-1", "title": "Something odd"}}
ADVISORY: dict[str, Any] = {
    "finding_info": {"uid": "trivy:img:GHSA-4xh5-x5gv-qwph:pip", "title": "pip symlinks"},
    "vulnerabilities": [{"related_vulnerabilities": ["GHSA-4xh5-x5gv-qwph"]}],
}

CASES = [
    (VULNERABILITY, "cve:CVE-2024-6387", "CVE-2024-6387", "vulnerability"),
    (CHECK, "wazuh:check:cis_ubuntu24-04:28500", "Ensure SSH root login is disabled", "check"),
    (CHECK_WITHOUT_STANDARD, "wazuh:check:s3_bucket_public", "Bucket is public", "check"),
    (RULE, "wazuh:rule:5715", "sshd: authentication success.", "rule"),
    (OTHER, "wazuh:finding:x-1", "Something odd", "finding"),
    (ADVISORY, "advisory:GHSA-4xh5-x5gv-qwph", "GHSA-4xh5-x5gv-qwph", "vulnerability"),
]


@pytest.mark.parametrize(("ocsf", "key", "title", "kind"), CASES)
def test_problem_keys(ocsf: dict[str, Any], key: str, title: str, kind: str) -> None:
    dedup = ocsf["finding_info"]["uid"]

    assert problem_of(ocsf, "wazuh", dedup) == (key, title)
    assert kind_of(key) == kind


def test_a_cve_is_one_problem_across_connectors() -> None:
    from_wazuh = problem_of(VULNERABILITY, "wazuh", "a")[0]
    from_trivy = problem_of(VULNERABILITY, "trivy", "b")[0]

    assert from_wazuh == from_trivy == "cve:CVE-2024-6387"


def test_a_resolved_check_is_titled_by_what_it_checks() -> None:
    ocsf = {
        "finding_info": {"title": "Failed: Root account has MFA enabled", "uid": "f1"},
        "compliance": {"checks": [{"uid": "iam_root_mfa", "name": "Root account has MFA enabled"}]},
    }
    assert problem_of(ocsf, "prowler", "f1")[1] == "Failed: Root account has MFA enabled"
    assert problem_of(ocsf, "prowler", "f1", resolved=True)[1] == "Root account has MFA enabled"
    cve = {"finding_info": {"title": "openssl"}, "vulnerabilities": [{"cve": {"uid": "CVE-1"}}]}
    assert problem_of(cve, "trivy", "f2", resolved=True)[1] == "CVE-1"


def test_keys_are_bounded() -> None:
    huge = {"finding_info": {"uid": "u", "analytic": {"uid": "r" * 2000, "name": "n"}}}

    assert len(problem_of(huge, "wazuh", "u")[0]) == 500


def test_the_migration_back_fills_the_same_keys(fresh_database_url: str) -> None:
    downgrade(fresh_database_url, "0004")
    engine = create_engine(fresh_database_url)
    legacy_rule: dict[str, Any] = {
        "finding_info": {"uid": "alert:9", "title": "Old alert"},
        "unmapped": {"rule_id": "510"},
    }
    # Advisory keys came with Trivy, after 0005: data from then (Wazuh) always has CVEs.
    rows = [*(case[0] for case in CASES if case[0] is not ADVISORY), legacy_rule]
    with engine.begin() as conn:
        source_id = uuid.uuid4()
        conn.execute(
            text(
                "INSERT INTO sources (id, connector, name, mode) "
                "VALUES (:id, 'wazuh', 'Wazuh', 'connect')"
            ),
            {"id": source_id},
        )
        conn.execute(text("SELECT lykoi_ensure_findings_partition(:ts)"), {"ts": NOW})
        for ocsf in rows:
            conn.execute(
                text(
                    "INSERT INTO findings (time, last_seen, source_id, dedup_key, class_uid, "
                    "category_uid, severity_id, title, ocsf) VALUES (:t, :t, :s, :d, 2004, 2, 3, "
                    ":title, CAST(:ocsf AS jsonb))"
                ),
                {
                    "t": NOW,
                    "s": source_id,
                    "d": ocsf["finding_info"]["uid"],
                    "title": ocsf["finding_info"]["title"],
                    "ocsf": json.dumps(ocsf),
                },
            )
    upgrade(fresh_database_url)
    with engine.connect() as conn:
        query = text("SELECT dedup_key, problem_key || '|' || problem_title FROM findings")
        stored: dict[str, str] = {dedup: value for dedup, value in conn.execute(query)}
    engine.dispose()

    for ocsf in rows[:-1]:
        dedup = ocsf["finding_info"]["uid"]
        key, title = problem_of(ocsf, "wazuh", dedup)
        assert stored[dedup] == f"{key}|{title}"
    assert stored["alert:9"] == "wazuh:rule:510|Old alert"


@pytest.mark.parametrize("name", sorted(RECORDED))
def test_recorded_sources_keep_their_golden_problem_keys(name: str) -> None:
    connector_name, path, _, _ = RECORDED[name]
    connector = _connector(name)
    keys: dict[str, str] = {}
    if isinstance(connector, FileSource):  # a results file, as the tool wrote it
        with path.open("rb") as stream:
            records = list(connector.parse(stream))
    else:
        records = load_recorded(path)
    for record in records:
        for model in connector.normalize(record):
            body = model.model_dump(mode="json", exclude_none=True)
            dedup = body["finding_info"]["uid"]
            keys[dedup] = problem_of(body, connector_name, dedup)[0]
    golden = GOLDEN / f"{name}.problems.json"

    if os.environ.get("LYKOI_UPDATE_GOLDEN"):
        golden.write_text(json.dumps(dict(sorted(keys.items())), indent=2) + "\n")

    expected = json.loads(golden.read_text())
    assert keys == expected, (
        "Problem keys changed. If on purpose, review the diff of "
        f"{golden.relative_to(ROOT)} after LYKOI_UPDATE_GOLDEN=1, and plan a recompute."
    )


def test_recompute_restores_keys_after_a_rule_change(fresh_database_url: str) -> None:
    async def load() -> None:
        engine = create_async_engine(fresh_database_url)
        async with async_sessionmaker(engine, expire_on_commit=False)() as session:
            source = Source(connector="wazuh", name="Lab", mode="connect")
            session.add(source)
            await session.commit()
            await ingest(
                session,
                source.id,
                _connector("wazuh-lab-4.14.9"),
                load_recorded(RECORDED["wazuh-lab-4.14.9"][1]),
            )
        await engine.dispose()

    asyncio.run(load())
    engine = create_engine(fresh_database_url)
    with engine.begin() as conn:
        # As if the rules had been different when these were stored.
        conn.execute(
            update(Finding)
            .where(Finding.problem_key.startswith("cve:"))
            .values(problem_key="old:rule", problem_title="Old")
        )
        stale = conn.execute(
            text("SELECT count(*) FROM findings WHERE problem_key = 'old:rule'")
        ).scalar_one()

    assert stale > 0
    assert recompute(fresh_database_url, batch=7) == stale
    assert recompute(fresh_database_url) == 0
    with engine.connect() as conn:
        assert (
            conn.execute(
                text("SELECT count(*) FROM findings WHERE problem_key = 'old:rule'")
            ).scalar_one()
            == 0
        )
    engine.dispose()
