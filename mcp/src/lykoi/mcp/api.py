# SPDX-License-Identifier: AGPL-3.0-or-later
"""The Lykoi API, as the MCP server calls it: GET only, with the caller's token."""

from typing import Any

import httpx

from lykoi.mcp import __version__

TIMEOUT = 30.0
# Scopes a token handed to an agent may have (ADR 0018): reading, nothing else.
MCP_SCOPES = (
    "entities:read",
    "findings:read",
    "incidents:read",
    "posture:read",
    "sources:read",
)
MAKE_TOKEN = "python -m lykoi.api.admin create-token NAME --mcp"  # noqa: S105 - a command


class ApiError(Exception):
    """The API answered with an error, said in words an agent can pass on."""

    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status


class TokenRefused(Exception):
    """A token the MCP server will not use: invalid (401), or able to change things (403)."""

    def __init__(self, message: str, status: int = 401) -> None:
        super().__init__(message)
        self.status = status


class Api:
    """One token's view of the API."""

    def __init__(
        self, url: str, token: str, *, transport: httpx.AsyncBaseTransport | None = None
    ) -> None:
        self._client = httpx.AsyncClient(
            base_url=url.rstrip("/"),
            headers={
                "Authorization": f"Bearer {token}",
                "User-Agent": f"lykoi-mcp/{__version__}",
                "Accept": "application/json",
            },
            timeout=TIMEOUT,
            transport=transport,
            follow_redirects=False,
        )

    async def get(self, path: str, **params: Any) -> Any:
        query = {k: v for k, v in params.items() if v is not None and v != []}
        try:
            response = await self._client.get(path, params=query)
        except httpx.HTTPError as error:
            raise ApiError(0, f"Lykoi API unreachable: {type(error).__name__}") from error
        if response.status_code >= 400:
            raise ApiError(response.status_code, _problem(response))
        return response.json()

    async def check(self) -> dict[str, Any]:
        """The token's own record, if it may be used here; TokenRefused otherwise."""
        try:
            me: dict[str, Any] = await self.get("/v1/me")
        except ApiError as error:
            if error.status in (401, 403):
                raise TokenRefused(
                    f"Lykoi refused the token ({error}). Make one with: {MAKE_TOKEN}"
                ) from error
            raise
        read_only(me)
        return me

    async def aclose(self) -> None:
        await self._client.aclose()


def read_only(me: dict[str, Any]) -> None:
    """Refuse a token that can change things (ADR 0018): only ``…:read`` scopes."""
    if me.get("kind") != "user":
        raise TokenRefused(
            f"This is a runner token. Make a read-only one with: {MAKE_TOKEN}", status=403
        )
    writes = sorted(s for s in me.get("scopes") or [] if not str(s).endswith(":read"))
    if writes:
        raise TokenRefused(
            f"The token can change things ({', '.join(writes)}); the MCP server only takes "
            f"read-only tokens. Make one with: {MAKE_TOKEN}",
            status=403,
        )


def _problem(response: httpx.Response) -> str:
    """An RFC 9457 problem's title and detail, which Lykoi writes itself."""
    try:
        body = response.json()
    except ValueError:
        return f"Lykoi API error {response.status_code}"
    if not isinstance(body, dict):
        return f"Lykoi API error {response.status_code}"
    title = str(body.get("title") or f"error {response.status_code}")
    detail = body.get("detail")
    return f"{title}: {detail}" if isinstance(detail, str) and detail else title
