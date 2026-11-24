# SPDX-License-Identifier: AGPL-3.0-or-later
"""``lykoi-mcp stdio`` or ``lykoi-mcp http`` (ADR 0018).

Settings come from the environment:

- ``LYKOI_URL``: the Lykoi API, default ``http://127.0.0.1:8000``.
- ``LYKOI_TOKEN``: for stdio, a read-only token (``create-token NAME --mcp``). Over
  HTTP each request brings its own, and this is not read.
- ``LYKOI_MCP_ALLOWED_HOSTS``, ``LYKOI_MCP_ALLOWED_ORIGINS``: for HTTP, the Host and
  Origin headers to accept, separated by commas (``host:*`` allows any port).
  Defaults: ``127.0.0.1:*,localhost:*``, and no browser origin.

Over stdio, standard output carries the protocol: messages go to standard error.
"""

import argparse
import asyncio
import os
import sys
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

import httpx

from lykoi.mcp import __version__
from lykoi.mcp.api import Api, ApiError, TokenRefused
from lykoi.mcp.server import build
from lykoi.mcp.untrusted import Schema

DEFAULT_URL = "http://127.0.0.1:8000"


def _say(message: str) -> None:
    print(f"lykoi-mcp: {message}", file=sys.stderr)


def _list(name: str, default: str) -> list[str]:
    return [v.strip() for v in os.environ.get(name, default).split(",") if v.strip()]


async def schema_from(url: str, transport: httpx.AsyncBaseTransport | None = None) -> Schema:
    """The API's OpenAPI schema, which says which fields are untrusted."""
    async with httpx.AsyncClient(base_url=url.rstrip("/"), timeout=30, transport=transport) as c:
        response = await c.get("/openapi.json")
        response.raise_for_status()
        schema = Schema(response.json())
    if not schema.marks():
        raise ApiError(0, "The API's schema marks no untrusted field: refusing to run.")
    return schema


async def _stdio(url: str, token: str) -> None:
    api = Api(url, token)
    try:
        me = await api.check()
        schema = await schema_from(url)

        @asynccontextmanager
        async def api_for() -> AsyncIterator[Api]:
            yield api

        _say(f"connected to {url} as token {me.get('name')!r}, read-only")
        await build(api_for, schema).run_stdio_async()
    finally:
        await api.aclose()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="lykoi-mcp", description=__doc__.splitlines()[0])
    parser.add_argument("--version", action="version", version=__version__)
    transports = parser.add_subparsers(dest="transport", required=True)
    transports.add_parser("stdio", help="for an agent that starts this process")
    http = transports.add_parser("http", help="streamable HTTP, a token per request")
    http.add_argument("--host", default="127.0.0.1")
    http.add_argument("--port", type=int, default=8001)
    args = parser.parse_args(argv)
    url = os.environ.get("LYKOI_URL", DEFAULT_URL)
    try:
        if args.transport == "stdio":
            token = os.environ.get("LYKOI_TOKEN", "").strip()
            if not token:
                _say("set LYKOI_TOKEN to a read-only Lykoi token (create-token NAME --mcp)")
                return 2
            asyncio.run(_stdio(url, token))
            return 0
        import uvicorn

        from lykoi.mcp.http import app

        served = app(
            url,
            asyncio.run(schema_from(url)),
            allowed_hosts=_list("LYKOI_MCP_ALLOWED_HOSTS", "127.0.0.1:*,localhost:*"),
            allowed_origins=_list("LYKOI_MCP_ALLOWED_ORIGINS", ""),
        )
        _say(f"serving MCP on http://{args.host}:{args.port}/mcp for {url}")
        uvicorn.run(served, host=args.host, port=args.port, log_level="warning")
        return 0
    except (TokenRefused, ApiError, httpx.HTTPError) as error:
        _say(str(error) or type(error).__name__)
        return 1


if __name__ == "__main__":
    sys.exit(main())
