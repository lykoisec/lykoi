# SPDX-License-Identifier: AGPL-3.0-or-later
"""Authentication, scopes and audit against a real PostgreSQL."""

from collections.abc import Callable

from fastapi.testclient import TestClient

from lykoi.api.admin import create_token, revoke_token
from lykoi.api.security import PREFIX, generate_token, hash_token
from lykoi.core.db.models import AuditEntry

MakeToken = Callable[..., str]


def _auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def test_generated_tokens_are_random_and_only_hashed() -> None:
    first, second = generate_token(), generate_token()

    assert first.plain.startswith(PREFIX) and len(first.plain) == len(PREFIX) + 43
    assert first.plain != second.plain
    assert first.digest == hash_token(first.plain) and len(first.digest) == 32
    assert first.prefix == first.plain[:10]


def test_missing_and_unknown_tokens_get_401_problem(client: TestClient) -> None:
    for headers in (
        {},
        _auth("lykoi_not-a-real-token"),
        _auth("Basic abc"),
        {"Authorization": "nonsense"},
    ):
        response = client.get("/v1/me", headers=headers)

        assert response.status_code == 401
        assert response.headers["content-type"] == "application/problem+json"
        assert response.headers["www-authenticate"] == "Bearer"
        assert response.json()["title"] == "Unauthorized"


def test_revoked_and_expired_tokens_are_refused(client: TestClient, make_token: MakeToken) -> None:
    assert client.get("/v1/me", headers=_auth(make_token(revoked=True))).status_code == 401
    assert client.get("/v1/me", headers=_auth(make_token(expired=True))).status_code == 401


def test_me_describes_the_token(client: TestClient, make_token: MakeToken) -> None:
    response = client.get("/v1/me", headers=_auth(make_token("entities:read", "audit:read")))

    assert response.status_code == 200
    body = response.json()
    assert body["kind"] == "user"
    assert body["name"] == "test"
    assert body["scopes"] == ["audit:read", "entities:read"]
    assert body["connector"] is None
    assert body["expires_at"] is None
    assert body["session_ends_at"] is None


def test_runner_tokens_carry_their_connector(client: TestClient, make_token: MakeToken) -> None:
    body = client.get("/v1/me", headers=_auth(make_token("runner", kind="runner"))).json()

    assert body["kind"] == "runner"
    assert body["connector"] == "prowler"


def test_every_v1_call_is_audited(
    client: TestClient, make_token: MakeToken, audit_rows: Callable[[], list[AuditEntry]]
) -> None:
    before = len(audit_rows())
    client.get("/v1/me")
    client.get("/v1/me", headers=_auth(make_token("entities:read")))
    client.get("/health")

    rows = audit_rows()[before:]

    assert [(r.method, r.route, r.status, r.outcome) for r in rows] == [
        ("GET", "/v1/me", 401, "denied"),
        ("GET", "/v1/me", 200, "allowed"),
    ]
    assert rows[0].token_id is None
    assert rows[1].token_id is not None


def test_admin_creates_and_revokes_tokens(client: TestClient, database_url: str) -> None:
    token_id, plain = create_token(database_url, "first admin", ["tokens:admin", "audit:read"])

    assert client.get("/v1/me", headers=_auth(plain)).status_code == 200
    assert revoke_token(database_url, token_id) is True
    assert revoke_token(database_url, token_id) is False
    assert client.get("/v1/me", headers=_auth(plain)).status_code == 401


def test_admin_refuses_runner_and_unknown_scopes(database_url: str) -> None:
    for scopes in (["runner"], ["everything"]):
        try:
            create_token(database_url, "bad", scopes)
        except ValueError:
            continue
        raise AssertionError(f"accepted {scopes}")
