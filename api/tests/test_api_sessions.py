# SPDX-License-Identifier: AGPL-3.0-or-later
"""Portal sessions (ADR 0008) against a real PostgreSQL."""

import uuid
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select, update
from sqlalchemy.orm import Session

from lykoi.api.admin import revoke_token
from lykoi.api.app import create_app
from lykoi.api.security import CSRF_HEADER, SESSION_COOKIE, hash_token
from lykoi.api.settings import Settings
from lykoi.core.db.models import ApiSession, ApiToken, AuditEntry

MakeToken = Callable[..., str]
CSRF = {CSRF_HEADER: "1"}


@pytest.fixture
def portal(database_url: str) -> Iterator[TestClient]:
    """A client on HTTPS, so it sends the Secure session cookie back like a browser."""
    app = create_app(Settings(database_url=database_url))
    with TestClient(app, base_url="https://testserver") as test_client:
        yield test_client


def _sign_in(portal: TestClient, token: str) -> str:
    response = portal.post("/v1/sessions", json={"token": token}, headers=CSRF)
    assert response.status_code == 201, response.text
    return str(response.cookies[SESSION_COOKIE])


def _set_session(database_url: str, **values: object) -> None:
    engine = create_engine(database_url)
    with Session(engine) as session:
        session.execute(update(ApiSession).values(**values))
        session.commit()
    engine.dispose()


def test_sign_in_sets_a_strict_httponly_cookie_and_describes_the_token(
    portal: TestClient, make_token: MakeToken, database_url: str
) -> None:
    token = make_token("entities:read")

    response = portal.post("/v1/sessions", json={"token": token}, headers=CSRF)

    assert response.status_code == 201
    body = response.json()
    assert body["kind"] == "user"
    assert body["name"] == "test"
    assert body["scopes"] == ["entities:read"]
    ends = datetime.fromisoformat(body["session_ends_at"])
    assert timedelta(minutes=119) < ends - datetime.now(UTC) <= timedelta(minutes=120)

    cookie = response.headers["set-cookie"]
    for flag in ("HttpOnly", "Secure", "SameSite=strict", "Path=/v1", "Max-Age=43200"):
        assert flag.lower() in cookie.lower(), cookie
    assert token not in cookie

    engine = create_engine(database_url)
    with Session(engine) as session:
        stored = session.scalars(select(ApiSession.secret_hash)).all()
    engine.dispose()
    secret = response.cookies[SESSION_COOKIE]
    assert all(secret.encode() not in value for value in stored)


def test_the_session_authenticates_without_the_token(
    portal: TestClient, make_token: MakeToken
) -> None:
    _sign_in(portal, make_token("entities:read"))

    me = portal.get("/v1/me")
    assert me.status_code == 200
    assert me.json()["session_ends_at"] is not None
    assert portal.get("/v1/entities").status_code == 200
    assert portal.get("/v1/findings").status_code == 403  # the token's scopes still apply


def test_sign_in_refuses_bad_tokens_and_requests_without_the_csrf_header(
    portal: TestClient, make_token: MakeToken
) -> None:
    good = make_token("entities:read")

    assert portal.post("/v1/sessions", json={"token": good}).status_code == 403
    for token in ("lykoi_not-a-real-token", "nonsense", make_token(revoked=True)):
        response = portal.post("/v1/sessions", json={"token": token}, headers=CSRF)
        assert response.status_code == 401
        assert SESSION_COOKIE not in response.cookies
    runner = portal.post(
        "/v1/sessions", json={"token": make_token("runner", kind="runner")}, headers=CSRF
    )
    assert runner.status_code == 403
    assert "Runner tokens" in runner.json()["detail"]


def test_writes_with_a_session_need_the_csrf_header(
    portal: TestClient, make_token: MakeToken
) -> None:
    _sign_in(portal, make_token("sources:write"))
    path = f"/v1/sources/{uuid.uuid4()}"

    refused = portal.delete(path)
    assert refused.status_code == 403
    assert CSRF_HEADER in refused.json()["detail"]
    assert portal.delete(path, headers=CSRF).status_code == 404


def test_a_bearer_token_wins_over_the_cookie(portal: TestClient, make_token: MakeToken) -> None:
    _sign_in(portal, make_token("entities:read"))

    response = portal.get("/v1/me", headers={"Authorization": "Bearer lykoi_wrong"})

    assert response.status_code == 401
    # Bearer callers never need the CSRF header, even with a cookie present.
    writer = make_token("sources:write")
    deleted = portal.delete(
        f"/v1/sources/{uuid.uuid4()}", headers={"Authorization": f"Bearer {writer}"}
    )
    assert deleted.status_code == 404


def test_sign_out_ends_the_session(portal: TestClient, make_token: MakeToken) -> None:
    secret = _sign_in(portal, make_token("entities:read"))

    assert portal.delete("/v1/sessions/current").status_code == 403  # CSRF header missing
    response = portal.delete("/v1/sessions/current", headers=CSRF)

    assert response.status_code == 204
    assert 'lykoi_session=""' in response.headers["set-cookie"]
    assert SESSION_COOKIE not in portal.cookies
    assert portal.get("/v1/me", headers={"Cookie": f"{SESSION_COOKIE}={secret}"}).status_code == 401


@pytest.mark.parametrize(
    "values",
    [
        {"last_used_at": datetime.now(UTC) - timedelta(minutes=121)},
        {"expires_at": datetime.now(UTC) - timedelta(seconds=1)},
        {"revoked_at": datetime.now(UTC)},
    ],
    ids=["idle", "too-old", "revoked"],
)
def test_ended_sessions_are_refused(
    portal: TestClient, make_token: MakeToken, database_url: str, values: dict[str, datetime]
) -> None:
    _sign_in(portal, make_token("entities:read"))
    assert portal.get("/v1/me").status_code == 200

    _set_session(database_url, **values)

    assert portal.get("/v1/me").status_code == 401


def test_revoking_the_token_ends_its_sessions(
    portal: TestClient, make_token: MakeToken, database_url: str
) -> None:
    token = make_token("entities:read")
    _sign_in(portal, token)
    engine = create_engine(database_url)
    with Session(engine) as session:
        token_id = session.scalars(
            select(ApiToken.id).where(ApiToken.token_hash == hash_token(token))
        ).one()
    engine.dispose()

    assert revoke_token(database_url, token_id) is True

    assert portal.get("/v1/me").status_code == 401


def test_sign_in_and_session_calls_are_audited_with_the_token(
    portal: TestClient, make_token: MakeToken, audit_rows: Callable[[], list[AuditEntry]]
) -> None:
    before = len(audit_rows())
    portal.post("/v1/sessions", json={"token": "lykoi_wrong"}, headers=CSRF)
    _sign_in(portal, make_token("entities:read"))
    portal.get("/v1/me")

    rows = audit_rows()[before:]

    assert [(r.method, r.route, r.status, r.outcome) for r in rows] == [
        ("POST", "/v1/sessions", 401, "denied"),
        ("POST", "/v1/sessions", 201, "allowed"),
        ("GET", "/v1/me", 200, "allowed"),
    ]
    assert rows[0].token_id is None
    assert rows[1].token_id is not None and rows[1].token_id == rows[2].token_id


def test_the_cookie_can_drop_secure_for_a_plain_http_lab(
    database_url: str, make_token: MakeToken
) -> None:
    settings = Settings(database_url=database_url, session_cookie_secure=False)
    with TestClient(create_app(settings)) as plain_http:
        response = plain_http.post(
            "/v1/sessions", json={"token": make_token("entities:read")}, headers=CSRF
        )
        assert response.status_code == 201
        assert "secure" not in response.headers["set-cookie"].lower()
        assert plain_http.get("/v1/me").status_code == 200
