# SPDX-License-Identifier: AGPL-3.0-or-later
"""The MCP server against the real API and the demo (ADR 0018): what an agent sees."""

import asyncio
import json
import os
from collections.abc import AsyncIterator, Iterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from typing import Any

import httpx
import pytest
from fastapi import FastAPI
from mcp import Client
from starlette.testclient import TestClient

from lykoi.api.admin import MCP_SCOPES, create_token
from lykoi.api.app import create_app
from lykoi.api.demo import load
from lykoi.api.settings import Settings
from lykoi.core.secrets import generate_key
from lykoi.mcp import http
from lykoi.mcp.__main__ import schema_from
from lykoi.mcp.api import Api, TokenRefused
from lykoi.mcp.server import build

NOW = datetime(2026, 11, 21, 12, 0, tzinfo=UTC)
# The demo stores (fake) source credentials, encrypted with this key.
os.environ.setdefault("LYKOI_SECRET_KEY", generate_key())
URL = "http://lykoi.test"


class World:
    def __init__(self, app: FastAPI, admin: str, reader: str) -> None:
        self.app, self.admin, self.reader = app, admin, reader

    def transport(self) -> httpx.ASGITransport:
        return httpx.ASGITransport(app=self.app)


@pytest.fixture
def world(fresh_database_url: str) -> Iterator[World]:
    loaded = load(fresh_database_url, NOW, scale=0.05)
    _, reader = create_token(fresh_database_url, "agent", MCP_SCOPES)
    app = create_app(Settings(database_url=fresh_database_url))
    with TestClient(app):  # runs the API's lifespan
        yield World(app, loaded.token, reader)


async def _tools(world: World) -> AsyncIterator[Client]:
    api = Api(URL, world.reader, transport=world.transport())
    await api.check()
    schema = await schema_from(URL, world.transport())

    @asynccontextmanager
    async def api_for() -> AsyncIterator[Api]:
        yield api

    async with Client(build(api_for, schema)) as client:
        yield client
    await api.aclose()


async def _call(client: Client, name: str, **arguments: Any) -> Any:
    result = await client.call_tool(name, arguments)
    assert not result.is_error, result.content
    return result.structured_content


def test_an_agent_reads_the_demo_with_untrusted_text_wrapped(world: World) -> None:
    async def scenario() -> dict[str, Any]:
        found: dict[str, Any] = {}
        async for client in _tools(world):
            tools = (await client.list_tools()).tools
            found["tools"] = {t.name: t.annotations for t in tools}
            found["posture"] = await _call(client, "get_posture")
            incidents = await _call(client, "list_incidents", limit=20)
            found["incidents"] = incidents
            exposed = next(
                i
                for i in incidents["items"]
                if i["title"]["untrusted"].startswith("Exploited vulnerability")
                and i["title"]["untrusted"].endswith("web-prod-03")
            )
            found["incident"] = await _call(client, "get_incident", incident_id=exposed["id"])
            hosts = await _call(client, "search_entities", query="web-prod-03", kind="host")
            found["hosts"] = hosts
            found["entity"] = await _call(
                client, "get_entity", entity_id=hosts["items"][0]["id"], findings=5
            )
            found["problems"] = await _call(client, "list_problems", kind="vulnerability", limit=5)
            missing = await client.call_tool(
                "get_incident", {"incident_id": "00000000-0000-0000-0000-000000000000"}
            )
            found["missing"] = (missing.is_error, missing.content[0].text)  # type: ignore[union-attr]
        return found

    found = asyncio.run(scenario())

    assert set(found["tools"]) == {
        "get_posture",
        "list_incidents",
        "get_incident",
        "list_problems",
        "search_entities",
        "get_entity",
        "get_entity_graph",
        "get_finding",
    }
    assert all(a.read_only_hint and not a.open_world_hint for a in found["tools"].values())
    assert found["posture"]["open_incidents"]["critical"] >= 1
    # Titles, names and path steps come from sources: wrapped. Lykoi's own words are not.
    incident = found["incident"]
    assert incident["severity"] == "critical"
    assert {
        "from": {"untrusted": "web-prod-03"},
        "relationship": "has IP",
        "to": {"untrusted": "203.0.113.10"},
    } in incident["explanation"]["path"]
    assert all(isinstance(e["name"], dict) for e in incident["entities"])
    assert (
        incident["explanation"]["rule"]["name"] == "Exploited vulnerability exposed to the internet"
    )
    host = found["entity"]["entity"]
    assert host["display_name"] == {"untrusted": "web-prod-03"}
    assert {"AWS production (demo)", "Wazuh (demo)"} <= set(host["sources"])
    assert found["entity"]["open_findings"]["items"]
    assert found["entity"]["relationships"]["nodes"]
    assert found["problems"]["items"]
    assert found["missing"][0] is True and "not found" in found["missing"][1].lower()


def test_a_token_that_can_write_is_refused(world: World) -> None:
    async def check() -> None:
        api = Api(URL, world.admin, transport=world.transport())
        try:
            await api.check()
        finally:
            await api.aclose()

    with pytest.raises(TokenRefused) as refused:
        asyncio.run(check())

    assert refused.value.status == 403 and "incidents:write" in str(refused.value)


def test_over_http_every_request_brings_a_read_only_token(world: World) -> None:
    schema = asyncio.run(schema_from(URL, world.transport()))
    served = http.app(
        URL,
        schema,
        allowed_hosts=["testserver"],
        allowed_origins=[],
        transport=world.transport(),
    )
    headers = {"Accept": "application/json, text/event-stream"}

    def rpc(client: TestClient, token: str | None, method: str, params: dict[str, Any]) -> Any:
        auth = {"Authorization": f"Bearer {token}"} if token else {}
        return client.post(
            "/mcp",
            headers={**headers, **auth},
            json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params},
        )

    hello = {
        "protocolVersion": "2025-11-25",
        "capabilities": {},
        "clientInfo": {"name": "test", "version": "1"},
    }
    with TestClient(served) as client:
        assert rpc(client, None, "initialize", hello).status_code == 401
        refused = rpc(client, world.admin, "initialize", hello)
        assert refused.status_code == 403 and "--mcp" in refused.json()["error"]
        assert rpc(client, "lykoi_not-a-token", "initialize", hello).status_code == 401

        assert rpc(client, world.reader, "initialize", hello).status_code == 200
        called = rpc(
            client,
            world.reader,
            "tools/call",
            {"name": "search_entities", "arguments": {"query": "jump-01"}},
        )
        assert called.status_code == 200, called.text
        result = called.json()["result"]
        names = [e["display_name"] for e in result["structuredContent"]["items"]]
        assert {"untrusted": "jump-01"} in names
        assert "jump-01" in json.dumps(result["content"])

        # Another site's page cannot drive it through the browser (DNS rebinding).
        rebound = client.post(
            "/mcp",
            headers={**headers, "Authorization": f"Bearer {world.reader}", "Host": "evil.example"},
            json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": hello},
        )
        assert rebound.status_code in (403, 421)
