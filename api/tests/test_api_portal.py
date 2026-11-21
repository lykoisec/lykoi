# SPDX-License-Identifier: AGPL-3.0-or-later
"""The API serves the built portal on its own origin, with security headers (ADR 0007)."""

from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from lykoi.api import portal
from lykoi.api.app import create_app


@pytest.fixture
def built(tmp_path: Path) -> Path:
    (tmp_path / "assets").mkdir()
    (tmp_path / "index.html").write_text("<!doctype html><title>Lykoi</title>")
    (tmp_path / "assets" / "index-abc123.js").write_text("console.log('portal')")
    (tmp_path / "favicon.svg").write_text("<svg/>")
    (tmp_path.parent / "outside.txt").write_text("not part of the portal")
    return tmp_path


@pytest.fixture
def client(built: Path) -> Iterator[TestClient]:
    with TestClient(create_app(portal_directory=built)) as test_client:
        yield test_client


def test_client_routes_get_the_page(client: TestClient) -> None:
    for path in ("/", "/incidents", "/entities/123?view=graph", "/settings/tokens/new"):
        response = client.get(path)

        assert response.status_code == 200, path
        assert "<title>Lykoi</title>" in response.text
        assert response.headers["cache-control"] == "no-cache"


def test_built_assets_are_cached_for_good(client: TestClient) -> None:
    asset = client.get("/assets/index-abc123.js")
    icon = client.get("/favicon.svg")

    assert asset.text == "console.log('portal')"
    assert asset.headers["cache-control"] == "public, max-age=31536000, immutable"
    assert icon.headers["cache-control"] == "no-cache"


def test_the_portal_never_shadows_the_api(client: TestClient) -> None:
    unknown = client.get("/v1/nothing-here")
    unknown_post = client.post("/v1/nothing-here")

    assert unknown.status_code == unknown_post.status_code == 404
    assert unknown.headers["content-type"] == "application/problem+json"
    assert client.get("/health").json() == {"status": "ok"}
    assert client.get("/v1/me").status_code in (401, 503)


def test_files_outside_the_portal_are_never_served(built: Path) -> None:
    assert portal._file(built.resolve(), "../outside.txt") is None
    assert portal._file(built.resolve(), "assets/index-abc123.js") is not None


def test_every_response_has_security_headers(client: TestClient) -> None:
    page = client.get("/")
    docs = client.get("/docs")

    for response in (page, client.get("/health")):
        assert response.headers["x-content-type-options"] == "nosniff"
        assert response.headers["x-frame-options"] == "DENY"
        assert response.headers["referrer-policy"] == "no-referrer"
        assert "script-src 'self'" in response.headers["content-security-policy"]
        assert "frame-ancestors 'none'" in response.headers["content-security-policy"]
    # Swagger UI loads from a CDN, so the API docs keep FastAPI's defaults.
    assert "content-security-policy" not in docs.headers


def test_without_a_built_portal_nothing_is_served(tmp_path: Path) -> None:
    with TestClient(create_app(portal_directory=None)) as bare:
        assert bare.get("/").status_code == 404
        assert bare.get("/health").status_code == 200
