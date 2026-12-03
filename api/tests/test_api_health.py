# SPDX-License-Identifier: AGPL-3.0-or-later
"""Tests for the health endpoint."""

from importlib import metadata

from fastapi.testclient import TestClient

from lykoi.api.app import create_app


def test_health_returns_ok() -> None:
    client = TestClient(create_app())

    response = client.get("/health")

    assert response.status_code == 200
    # The release version, as the workspace declares it (tests/test_versions.py).
    assert response.json() == {"status": "ok", "version": metadata.version("lykoi-api")}
    assert response.json()["version"] != "0.0.0"


def test_health_is_in_openapi_schema() -> None:
    schema = create_app().openapi()

    assert "/health" in schema["paths"]
    assert schema["info"]["license"]["identifier"] == "AGPL-3.0-or-later"
