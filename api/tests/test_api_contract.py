# SPDX-License-Identifier: AGPL-3.0-or-later
"""The /v1 contract: committed schema, permissions per route, untrusted fields."""

import json
import uuid
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from lykoi.api.openapi import render, schema
from lykoi.api.security import Scope

SNAPSHOT = Path(__file__).resolve().parents[1] / "openapi.json"
ID = str(uuid.uuid4())
KEY = "cve:CVE-1999-0001"
OTHER = str(uuid.uuid4())

# (method, path, scope, extra request arguments)
ROUTES: list[tuple[str, str, Scope, dict[str, Any]]] = [
    ("GET", "/v1/entities", Scope.ENTITIES_READ, {}),
    ("GET", "/v1/entities/facets", Scope.ENTITIES_READ, {}),
    ("GET", f"/v1/entities/{ID}", Scope.ENTITIES_READ, {}),
    ("GET", f"/v1/entities/{ID}/findings", Scope.FINDINGS_READ, {}),
    ("GET", f"/v1/entities/{ID}/merges", Scope.ENTITIES_READ, {}),
    ("POST", f"/v1/entities/{ID}/merges", Scope.INCIDENTS_WRITE, {"json": {"other_id": ID}}),
    ("GET", f"/v1/entities/{ID}/merge-suggestions", Scope.ENTITIES_READ, {}),
    (
        "POST",
        f"/v1/entities/{ID}/merge-suggestions/{OTHER}/dismiss",
        Scope.INCIDENTS_WRITE,
        {},
    ),
    ("POST", f"/v1/entity-merges/{ID}/undo", Scope.INCIDENTS_WRITE, {}),
    ("GET", "/v1/findings", Scope.FINDINGS_READ, {}),
    ("GET", "/v1/findings/groups", Scope.FINDINGS_READ, {}),
    ("GET", f"/v1/findings/groups/{KEY}", Scope.FINDINGS_READ, {}),
    ("GET", f"/v1/findings/{ID}", Scope.FINDINGS_READ, {}),
    ("GET", "/v1/incidents", Scope.INCIDENTS_READ, {}),
    ("GET", f"/v1/incidents/{ID}", Scope.INCIDENTS_READ, {}),
    ("PATCH", f"/v1/incidents/{ID}", Scope.INCIDENTS_WRITE, {"json": {"status": "resolved"}}),
    ("GET", "/v1/posture", Scope.POSTURE_READ, {}),
    ("GET", "/v1/connectors", Scope.SOURCES_READ, {}),
    ("GET", "/v1/sources", Scope.SOURCES_READ, {}),
    (
        "POST",
        "/v1/sources",
        Scope.SOURCES_WRITE,
        {"json": {"connector": "wazuh", "name": "Wazuh", "mode": "connect"}},
    ),
    ("GET", f"/v1/sources/{ID}", Scope.SOURCES_READ, {}),
    ("PATCH", f"/v1/sources/{ID}", Scope.SOURCES_WRITE, {"json": {"enabled": False}}),
    ("DELETE", f"/v1/sources/{ID}", Scope.SOURCES_WRITE, {}),
    ("POST", f"/v1/sources/{ID}/test", Scope.SOURCES_WRITE, {}),
    ("GET", f"/v1/sources/{ID}/runs", Scope.SOURCES_READ, {}),
    ("POST", f"/v1/sources/{ID}/runs", Scope.SOURCES_WRITE, {}),
    (
        "POST",
        f"/v1/sources/{ID}/imports",
        Scope.SOURCES_WRITE,
        {"files": {"file": ("r.json", b"[]")}},
    ),
    ("GET", f"/v1/imports/{ID}", Scope.SOURCES_READ, {}),
    ("GET", "/v1/runners", Scope.SOURCES_READ, {}),
    ("POST", "/v1/runner/jobs/next", Scope.RUNNER, {}),
    ("POST", f"/v1/runner/jobs/{ID}/status", Scope.RUNNER, {"json": {"status": "running"}}),
    ("POST", f"/v1/runner/jobs/{ID}/results", Scope.RUNNER, {"files": {"file": ("r.json", b"[]")}}),
    ("GET", "/v1/tokens", Scope.TOKENS_ADMIN, {}),
    (
        "POST",
        "/v1/tokens",
        Scope.TOKENS_ADMIN,
        {"json": {"name": "ci", "scopes": ["entities:read"]}},
    ),
    ("DELETE", f"/v1/tokens/{ID}", Scope.TOKENS_ADMIN, {}),
    ("GET", "/v1/audit", Scope.AUDIT_READ, {}),
]


NO_SCOPE = {"/v1/me", "/v1/sessions", "/v1/sessions/current"}

NOT_BUILT = {
    ("GET", "/v1/incidents"),
    ("GET", f"/v1/incidents/{ID}"),
    ("PATCH", f"/v1/incidents/{ID}"),
    ("GET", "/v1/posture"),
    ("POST", f"/v1/sources/{ID}/imports"),
    ("GET", f"/v1/imports/{ID}"),
    ("POST", "/v1/runner/jobs/next"),
    ("POST", f"/v1/runner/jobs/{ID}/status"),
    ("POST", f"/v1/runner/jobs/{ID}/results"),
}


def test_committed_schema_matches_the_code() -> None:
    assert SNAPSHOT.read_text() == render(), (
        "api/openapi.json is out of date. Review the API change, then run: "
        "uv run python -m lykoi.api.openapi > api/openapi.json"
    )


def test_every_route_is_covered_by_these_tests() -> None:
    documented = {
        (method.upper(), path)
        for path, operations in schema()["paths"].items()
        # Identity and sign-in routes need a token but no scope: see test_api_sessions.py.
        if path.startswith("/v1/") and path not in NO_SCOPE
        for method in operations
    }
    tested = {
        (method, path.replace(ID, "{" + _param(path) + "}") if ID in path else path)
        for method, path in (
            (m, p.replace(KEY, "{key}").replace(OTHER, "{other_id}")) for m, p, _, _ in ROUTES
        )
    }

    assert documented == tested


def _param(path: str) -> str:
    segment = path.split(ID)[0].rstrip("/").split("/")[-1]
    return {
        "entities": "entity_id",
        "entity-merges": "merge_id",
        "findings": "finding_id",
        "incidents": "incident_id",
        "sources": "source_id",
        "imports": "import_id",
        "jobs": "job_id",
        "tokens": "token_id",
    }[segment]


def test_every_v1_operation_requires_a_token() -> None:
    for path, operations in schema()["paths"].items():
        if not path.startswith("/v1/"):
            continue
        for method, operation in operations.items():
            if (method, path) == ("post", "/v1/sessions"):
                # Signing in is the one public route: the token travels in the body.
                assert operation["security"] == [], f"{method} {path}"
                continue
            assert operation.get("security") == [{"HTTPBearer": []}, {"LykoiSession": []}], (
                f"{method} {path}"
            )
            assert "401" in operation["responses"], f"{method} {path}"


def test_fields_from_sources_are_marked_untrusted() -> None:
    schemas = schema()["components"]["schemas"]

    for model, field in [
        ("FindingOut", "title"),
        ("FindingOut", "problem_key"),
        ("FindingGroupOut", "key"),
        ("FindingGroupOut", "title"),
        ("FindingGroupDetail", "description"),
        ("FindingGroupDetail", "remediation"),
        ("FindingDetail", "ocsf"),
        ("IncidentOut", "title"),
        ("EntityDetail", "attributes"),
        ("IdentifierOut", "value"),
        ("ImportOut", "filename"),
    ]:
        prop = schemas[model]["properties"][field]
        variants = [prop, *prop.get("anyOf", [])]
        assert any(v.get("x-lykoi-untrusted") for v in variants), f"{model}.{field}"


@pytest.mark.parametrize(("method", "path", "needed", "kwargs"), ROUTES)
def test_each_route_checks_its_scope(
    client: TestClient,
    make_token: Callable[..., str],
    method: str,
    path: str,
    needed: Scope,
    kwargs: dict[str, Any],
) -> None:
    others = [s.value for s in Scope if s not in (needed, Scope.RUNNER)]
    kind = "runner" if needed is Scope.RUNNER else "user"

    anonymous = client.request(method, path, **kwargs)
    wrong = client.request(method, path, headers=_auth(make_token(*others)), **kwargs)
    right = client.request(
        method, path, headers=_auth(make_token(needed.value, kind=kind)), **kwargs
    )

    assert anonymous.status_code == 401
    assert wrong.status_code == 403
    # With the scope, the route runs: built routes answer for real (404 for the random IDs
    # used here, 422 for incomplete bodies), the rest answer 501. Never a server error.
    assert right.status_code not in (401, 403, 500), right.text
    if (method, path) in NOT_BUILT:
        assert right.status_code == 501
        assert right.headers["content-type"] == "application/problem+json"
        assert json.loads(right.text)["status"] == 501


def _auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}
