# SPDX-License-Identifier: AGPL-3.0-or-later
"""Wiring the bundled Wazuh to Lykoi (ADR 0020), against fake Wazuh and indexer APIs."""

import base64
import json
from pathlib import Path
from typing import Any

import httpx
import pytest

from lykoi.connectors.wazuh import bundled
from lykoi.connectors.wazuh.config import WazuhConfig, WazuhSecrets


class FakeWazuh:
    """Just enough of the Wazuh server API's RBAC and the indexer's security API."""

    def __init__(self) -> None:
        self.policies: list[dict[str, Any]] = []
        self.roles: list[dict[str, Any]] = []
        self.users: list[dict[str, Any]] = []
        self.indexer: dict[str, dict[str, Any]] = {}
        self.calls: list[str] = []

    def _new(self, items: list[dict[str, Any]], item: dict[str, Any]) -> httpx.Response:
        item = {"id": len(items) + 100, **item}
        items.append(item)
        return httpx.Response(200, json={"data": {"affected_items": [item]}})

    def __call__(self, request: httpx.Request) -> httpx.Response:
        path, method = request.url.path, request.method
        self.calls.append(f"{method} {request.url.host}{path}")
        body = json.loads(request.content) if request.content else {}
        if request.url.host == "wazuh-indexer":
            user, _, password = (
                base64.b64decode(request.headers["authorization"].split()[1])
                .decode()
                .partition(":")
            )
            if (user, password) != ("admin", "indexer-admin"):
                return httpx.Response(401)
            if method == "PUT":
                self.indexer[path] = body
            return httpx.Response(200, json={"status": "OK"})
        if path == "/security/user/authenticate":
            return httpx.Response(200, json={"data": {"token": "jwt"}})
        listing = {"/security/policies": self.policies, "/security/roles": self.roles,
                   "/security/users": self.users}  # fmt: skip
        if method == "GET" and path in listing:
            return httpx.Response(200, json={"data": {"affected_items": listing[path]}})
        if method == "GET" and path == "/":
            return httpx.Response(200, json={"data": {"api_version": "v4.14.11"}})
        if method == "POST" and path == "/security/policies":
            return self._new(self.policies, body)
        if method == "POST" and path == "/security/roles":
            return self._new(self.roles, {**body, "policies": []})
        if method == "POST" and path == "/security/users":
            return self._new(self.users, {"username": body["username"], "roles": [],
                                          "password": body["password"]})  # fmt: skip
        if method == "POST" and path.endswith("/policies"):
            self.roles[0]["policies"].append(int(request.url.params["policy_ids"]))
            return httpx.Response(200, json={"data": {}})
        if method == "POST" and path.endswith("/roles"):
            self.users[0]["roles"].append(int(request.url.params["role_ids"]))
            return httpx.Response(200, json={"data": {}})
        if method == "PUT" and path.startswith("/security/users/"):
            self.users[0]["password"] = body["password"]
            return httpx.Response(200, json={"data": {}})
        return httpx.Response(404)


@pytest.fixture
def wazuh(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> FakeWazuh:
    ca = tmp_path / "root-ca.pem"
    ca.write_text("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n")
    monkeypatch.setattr(bundled, "CA", ca)
    for name, value in {
        "WAZUH_API_PASSWORD": "api-admin",
        "WAZUH_INDEXER_PASSWORD": "indexer-admin",
        "WAZUH_ENROLMENT_PASSWORD": "enrol-me",
        "LYKOI_WAZUH_AGENT_ADDRESS": "wazuh.example.com",
        "LYKOI_WAZUH_DASHBOARD_URL": "",
    }.items():
        monkeypatch.setenv(name, value)
    return FakeWazuh()


def provision(fake: FakeWazuh) -> dict[str, Any]:
    with httpx.Client(transport=httpx.MockTransport(fake)) as client:
        return bundled.provision(client, wait=0)


def test_lykoi_gets_read_only_users_and_a_working_source(wazuh: FakeWazuh) -> None:
    settings = provision(wazuh)

    (policy,) = wazuh.policies
    assert policy["policy"]["actions"] == ["agent:read", "sca:read", "syscollector:read"]
    assert wazuh.roles[0]["policies"] == [policy["id"]]
    assert wazuh.users[0]["username"] == "lykoi" and wazuh.users[0]["roles"] == [
        wazuh.roles[0]["id"]
    ]
    role = wazuh.indexer["/_plugins/_security/api/roles/lykoi_read"]
    assert role["index_permissions"][0]["allowed_actions"] == ["read"]
    assert wazuh.indexer["/_plugins/_security/api/rolesmapping/lykoi_read"] == {"users": ["lykoi"]}
    # What ensure-source stores: settings the connector accepts, with fresh passwords.
    config = WazuhConfig.model_validate(settings["config"])
    secrets = WazuhSecrets.model_validate(settings["secrets"])
    assert config.verify_tls and config.ca_cert_pem and config.agent_version == "4.14.11"
    assert config.agent_address == "wazuh.example.com" and config.dashboard_url is None
    assert secrets.manager_password.get_secret_value() == wazuh.users[0]["password"]
    indexer_user = wazuh.indexer["/_plugins/_security/api/internalusers/lykoi"]
    assert secrets.indexer_password.get_secret_value() == indexer_user["password"]
    assert secrets.enrolment_password is not None


def test_running_again_changes_passwords_and_duplicates_nothing(wazuh: FakeWazuh) -> None:
    first = provision(wazuh)
    second = provision(wazuh)

    assert (len(wazuh.policies), len(wazuh.roles), len(wazuh.users)) == (1, 1, 1)
    assert first["secrets"]["manager_password"] != second["secrets"]["manager_password"]
    assert wazuh.users[0]["password"] == second["secrets"]["manager_password"]


def test_passwords_meet_the_wazuh_api_rules() -> None:
    for _ in range(50):
        secret = bundled.password()
        assert 8 <= len(secret) <= 64
        assert any(c.isupper() for c in secret) and any(c.islower() for c in secret)
        assert any(c.isdigit() for c in secret) and any(not c.isalnum() for c in secret)


def test_a_missing_password_is_named_and_nothing_is_called(
    wazuh: FakeWazuh, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("WAZUH_API_PASSWORD")

    with pytest.raises(bundled.SetupError, match="WAZUH_API_PASSWORD"):
        provision(wazuh)
    assert wazuh.calls == []


def test_a_refusal_says_what_failed_without_secrets(
    wazuh: FakeWazuh, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("WAZUH_INDEXER_PASSWORD", "wrong-password")

    with pytest.raises(bundled.SetupError) as failed:
        provision(wazuh)
    assert "indexer" in str(failed.value) and "wrong-password" not in str(failed.value)
