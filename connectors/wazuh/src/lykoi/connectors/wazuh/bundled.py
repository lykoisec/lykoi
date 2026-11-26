# SPDX-License-Identifier: AGPL-3.0-or-later
"""Wire the Wazuh bundled with Lykoi's ``full`` Compose profile to Lykoi (ADR 0020).

    python -m lykoi.connectors.wazuh.bundled | python -m lykoi.api.admin ensure-source Wazuh wazuh

Makes Lykoi's read-only users in the bundled Wazuh, with a fresh random password on
every run, and prints the source's settings and credentials as JSON on standard
output, for ``ensure-source`` to store encrypted. Nothing is written to disk and no
password reaches a log. It reads, from the environment:

- ``WAZUH_API_PASSWORD``: the Wazuh API administrator (``wazuh-wui``).
- ``WAZUH_INDEXER_PASSWORD``: the indexer administrator (``admin``).
- ``WAZUH_ENROLMENT_PASSWORD``: what new agents enrol with.
- ``LYKOI_WAZUH_AGENT_ADDRESS``: the address agents reach the manager at, for the
  enrolment commands. Optional.
- ``LYKOI_WAZUH_DASHBOARD_URL``: the Wazuh dashboard, for "See in Wazuh" links.
  Optional.
"""

import json
import os
import secrets
import ssl
import string
import sys
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx

MANAGER = "https://wazuh-manager:55000"
INDEXER = "https://wazuh-indexer:9200"
CA = Path("/run/wazuh-ca/root-ca.pem")
USER = "lykoi"
ROLE = "lykoi-read"
INDEXER_ROLE = "lykoi_read"
# What the connector calls, and nothing else (connectors/wazuh/README.md).
API_POLICY = {
    "actions": ["agent:read", "sca:read", "syscollector:read"],
    "resources": ["agent:id:*"],
    "effect": "allow",
}
INDEXER_PERMISSIONS = {
    "description": "Lykoi: read alerts and vulnerabilities",
    "cluster_permissions": ["cluster:monitor/main"],
    "index_permissions": [
        {
            "index_patterns": ["wazuh-alerts-*", "wazuh-states-vulnerabilities-*"],
            "allowed_actions": ["read"],
        }
    ],
}
WAIT_SECONDS = 600.0


class SetupError(Exception):
    """The bundled Wazuh could not be wired, said in words that name no secret."""


def password() -> str:
    """Random, and within Wazuh's API rules: 8 to 64 characters, with upper and lower
    case letters, a digit and a symbol."""
    body = "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(40))
    return f"Lk7.{body}"


def _env(name: str, *, required: bool = True) -> str:
    value = os.environ.get(name, "").strip()
    if required and not value:
        raise SetupError(f"Set {name} in deploy/.env.")
    return value


def _wait[T](what: str, attempt: Callable[[], T], deadline: float) -> T:
    """Retry until the service answers: on a first start the indexer takes a while."""
    while True:
        try:
            return attempt()
        except (httpx.HTTPError, SetupError) as error:
            if time.monotonic() > deadline:
                raise SetupError(f"{what} did not become ready: {error}") from None
            time.sleep(5)


def _check(response: httpx.Response, what: str) -> Any:
    if response.status_code >= 400:
        raise SetupError(f"{what} failed with HTTP {response.status_code}.")
    return response.json() if response.content else {}


class Manager:
    """The Wazuh server API, as its administrator."""

    def __init__(self, client: httpx.Client, admin: str, admin_password: str) -> None:
        response = client.post(
            f"{MANAGER}/security/user/authenticate", auth=(admin, admin_password)
        )
        token = _check(response, "Logging in to the Wazuh API")["data"]["token"]
        self.client = client
        self.headers = {"Authorization": f"Bearer {token}"}

    def call(self, method: str, path: str, what: str, **kwargs: Any) -> Any:
        response = self.client.request(method, f"{MANAGER}{path}", headers=self.headers, **kwargs)
        return _check(response, what).get("data") or {}

    def _find(self, path: str, field: str, name: str) -> dict[str, Any] | None:
        items = self.call("GET", path, f"Listing {path}", params={"limit": 500})
        return next((i for i in items.get("affected_items", []) if i.get(field) == name), None)

    def version(self) -> str:
        return str(self.call("GET", "/", "Reading the Wazuh API version").get("api_version", ""))

    def ensure_reader(self, secret: str) -> None:
        """The ``lykoi`` user, with a role that only reads agents, SCA and inventory."""
        policy = self._find("/security/policies", "name", ROLE)
        if policy is None:
            policy = self.call(
                "POST", "/security/policies", "Creating the policy",
                json={"name": ROLE, "policy": API_POLICY},
            )["affected_items"][0]  # fmt: skip
        elif policy.get("policy") != API_POLICY:
            self.call(
                "PUT", f"/security/policies/{policy['id']}", "Updating the policy",
                json={"policy": API_POLICY},
            )  # fmt: skip
        role = self._find("/security/roles", "name", ROLE)
        if role is None:
            role = self.call("POST", "/security/roles", "Creating the role", json={"name": ROLE})[
                "affected_items"
            ][0]
        if policy["id"] not in role.get("policies", []):
            self.call(
                "POST", f"/security/roles/{role['id']}/policies", "Linking the policy",
                params={"policy_ids": policy["id"]},
            )  # fmt: skip
        user = self._find("/security/users", "username", USER)
        if user is None:
            user = self.call(
                "POST", "/security/users", "Creating the user",
                json={"username": USER, "password": secret},
            )["affected_items"][0]  # fmt: skip
        else:
            self.call(
                "PUT", f"/security/users/{user['id']}", "Setting the user's password",
                json={"password": secret},
            )  # fmt: skip
        if role["id"] not in user.get("roles", []):
            self.call(
                "POST", f"/security/users/{user['id']}/roles", "Giving the user its role",
                params={"role_ids": role["id"]},
            )  # fmt: skip


def ensure_indexer_reader(client: httpx.Client, admin_password: str, secret: str) -> None:
    """The indexer's ``lykoi`` user, which reads alerts and vulnerabilities only."""
    auth = ("admin", admin_password)
    api = f"{INDEXER}/_plugins/_security/api"
    _check(
        client.put(f"{api}/roles/{INDEXER_ROLE}", auth=auth, json=INDEXER_PERMISSIONS),
        "Creating the indexer role",
    )
    _check(
        client.put(
            f"{api}/internalusers/{USER}",
            auth=auth,
            json={"password": secret, "description": "Lykoi: read-only"},
        ),
        "Creating the indexer user",
    )
    _check(
        client.put(f"{api}/rolesmapping/{INDEXER_ROLE}", auth=auth, json={"users": [USER]}),
        "Giving the indexer user its role",
    )


def provision(client: httpx.Client, *, wait: float = WAIT_SECONDS) -> dict[str, Any]:
    """Make the read-only users and return the source's settings and credentials."""
    api_password = _env("WAZUH_API_PASSWORD")
    indexer_password = _env("WAZUH_INDEXER_PASSWORD")
    enrolment = _env("WAZUH_ENROLMENT_PASSWORD")
    deadline = time.monotonic() + wait

    def indexer_ready() -> None:
        _check(client.get(f"{INDEXER}/", auth=("admin", indexer_password)), "The indexer")

    _wait("The Wazuh indexer", indexer_ready, deadline)
    manager = _wait(
        "The Wazuh API",
        lambda: Manager(client, _env("WAZUH_API_USERNAME", required=False) or "wazuh-wui",
                        api_password),
        deadline,
    )  # fmt: skip
    api_secret, indexer_secret = password(), password()
    manager.ensure_reader(api_secret)
    ensure_indexer_reader(client, indexer_password, indexer_secret)
    config: dict[str, Any] = {
        "manager_url": MANAGER,
        "indexer_url": INDEXER,
        "manager_username": USER,
        "indexer_username": USER,
        "instance": "wazuh",
        "ca_cert_pem": CA.read_text(),
        "verify_tls": True,
        "agent_version": manager.version().lstrip("v") or None,
        "agent_address": _env("LYKOI_WAZUH_AGENT_ADDRESS", required=False) or None,
        "dashboard_url": _env("LYKOI_WAZUH_DASHBOARD_URL", required=False) or None,
    }
    return {
        "config": config,
        "secrets": {
            "manager_password": api_secret,
            "indexer_password": indexer_secret,
            "enrolment_password": enrolment,
        },
    }


def main() -> int:
    try:
        trusted = ssl.create_default_context(cafile=str(CA))
        with httpx.Client(verify=trusted, timeout=30.0) as client:
            settings = provision(client)
    except (SetupError, OSError) as error:
        print(f"Bundled Wazuh: {error}", file=sys.stderr)
        return 1
    json.dump(settings, sys.stdout)
    print("Bundled Wazuh: read-only users ready for Lykoi.", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
