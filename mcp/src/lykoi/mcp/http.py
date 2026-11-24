# SPDX-License-Identifier: AGPL-3.0-or-later
"""MCP over streamable HTTP (ADR 0018): each request brings a Lykoi token.

The token is checked against the API (read-only scopes only) and cached for a minute,
by its hash. Tools then call the API with that same token, so every caller is
authorised and audited as itself. Lykoi has no OAuth server, so this is a plain
bearer check rather than the SDK's OAuth resource server.
"""

import hashlib
import json
import time
from collections import OrderedDict
from collections.abc import AsyncIterator, Awaitable, Callable, MutableMapping
from contextlib import asynccontextmanager
from contextvars import ContextVar
from typing import Any

import httpx
from mcp.server.transport_security import TransportSecuritySettings
from starlette.applications import Starlette

from lykoi.mcp.api import Api, ApiError, TokenRefused
from lykoi.mcp.server import build
from lykoi.mcp.untrusted import Schema

Scope = MutableMapping[str, Any]
Receive = Callable[[], Awaitable[MutableMapping[str, Any]]]
Send = Callable[[MutableMapping[str, Any]], Awaitable[None]]
ASGIApp = Callable[[Scope, Receive, Send], Awaitable[None]]

CACHE_SECONDS = 60.0
CACHE_SIZE = 1000
PATH = "/mcp"

# The token of the request being served; tools read it through ``api_for``.
current_token: ContextVar[str | None] = ContextVar("lykoi_mcp_token", default=None)


class TokenGate:
    """Lets a request through only with a read-only Lykoi token."""

    def __init__(
        self, app: ASGIApp, url: str, transport: httpx.AsyncBaseTransport | None = None
    ) -> None:
        self.app, self.url, self.transport = app, url, transport
        self._checked: OrderedDict[str, tuple[float, tuple[int, str] | None]] = OrderedDict()

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)  # lifespan
            return
        token = _bearer(scope)
        if token is None:
            await _deny(send, 401, "Send a Lykoi token: Authorization: Bearer <token>.")
            return
        refused = await self._refusal(token)
        if refused is not None:
            await _deny(send, *refused)
            return
        reset = current_token.set(token)
        try:
            await self.app(scope, receive, send)
        finally:
            current_token.reset(reset)

    async def _refusal(self, token: str) -> tuple[int, str] | None:
        """None if the token may be used, else the HTTP status and why not."""
        key = hashlib.sha256(token.encode()).hexdigest()
        now = time.monotonic()
        cached = self._checked.get(key)
        if cached is not None and cached[0] > now:
            return cached[1]
        api = Api(self.url, token, transport=self.transport)
        try:
            await api.check()
            refusal = None
        except TokenRefused as error:
            refusal = (error.status, str(error))
        except ApiError as error:
            return 502, str(error)  # the API failed: not the token's fault, not cached
        finally:
            await api.aclose()
        self._checked[key] = (now + CACHE_SECONDS, refusal)
        self._checked.move_to_end(key)
        while len(self._checked) > CACHE_SIZE:
            self._checked.popitem(last=False)
        return refusal


def _bearer(scope: Scope) -> str | None:
    for name, value in scope.get("headers") or []:
        if name == b"authorization":
            kind, _, token = bytes(value).decode("latin-1").partition(" ")
            if kind.lower() == "bearer" and token.strip():
                return str(token.strip())
    return None


async def _deny(send: Send, status: int, message: str) -> None:
    body = json.dumps({"error": message}).encode()
    headers = [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode())]
    if status == 401:
        headers.append((b"www-authenticate", b'Bearer realm="lykoi"'))
    await send({"type": "http.response.start", "status": status, "headers": headers})
    await send({"type": "http.response.body", "body": body})


def app(
    url: str,
    schema: Schema,
    *,
    allowed_hosts: list[str],
    allowed_origins: list[str],
    transport: httpx.AsyncBaseTransport | None = None,
) -> ASGIApp:
    """The HTTP server: the token gate in front of the SDK's streamable HTTP app."""

    @asynccontextmanager
    async def api_for() -> AsyncIterator[Api]:
        token = current_token.get()
        if token is None:  # pragma: no cover - the gate always sets it
            raise TokenRefused("No token for this request.")
        api = Api(url, token, transport=transport)
        try:
            yield api
        finally:
            await api.aclose()

    inner: Starlette = build(api_for, schema).streamable_http_app(
        streamable_http_path=PATH,
        stateless_http=True,
        json_response=True,
        transport_security=TransportSecuritySettings(
            enable_dns_rebinding_protection=True,
            allowed_hosts=allowed_hosts,
            allowed_origins=allowed_origins,
        ),
    )
    return TokenGate(inner, url, transport)
