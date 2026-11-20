# SPDX-License-Identifier: AGPL-3.0-or-later
"""Problem keys: the Python rules, and the migration's SQL back-fill agreeing with them."""

import json
import uuid
from datetime import UTC, datetime
from typing import Any

import pytest
from sqlalchemy import create_engine, text

from lykoi.core.db.migrate import downgrade, upgrade
from lykoi.core.problems import kind_of, problem_of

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

CASES = [
    (VULNERABILITY, "cve:CVE-2024-6387", "CVE-2024-6387", "vulnerability"),
    (CHECK, "wazuh:check:cis_ubuntu24-04:28500", "Ensure SSH root login is disabled", "check"),
    (CHECK_WITHOUT_STANDARD, "wazuh:check:s3_bucket_public", "Bucket is public", "check"),
    (RULE, "wazuh:rule:5715", "sshd: authentication success.", "rule"),
    (OTHER, "wazuh:finding:x-1", "Something odd", "finding"),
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
    rows = [*(case[0] for case in CASES), legacy_rule]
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
