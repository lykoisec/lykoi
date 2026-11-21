# SPDX-License-Identifier: AGPL-3.0-or-later
"""Serve the built portal on the same origin as /v1 (ADR 0007), and security headers.

The portal is a single-page app: known files are served as they are, every
other path gets ``index.html`` and the client routes it. Paths under /v1 never
fall back to the portal, so a wrong API path stays a 404 problem. The portal is the router's
fallback, used only when no route matched.
"""

import os
from pathlib import Path

from fastapi import FastAPI, Request, Response
from fastapi.responses import FileResponse
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.types import Receive, Scope, Send

DEFAULT_DIR = Path("/opt/lykoi/portal")

# Everything the portal loads is its own: no inline scripts, no third parties.
PORTAL_CSP = "; ".join(
    [
        "default-src 'self'",
        "script-src 'self'",
        "style-src 'self'",
        "img-src 'self'",
        "font-src 'self'",
        "connect-src 'self'",
        "object-src 'none'",
        "base-uri 'none'",
        "form-action 'self'",
        "frame-ancestors 'none'",
    ]
)
# The interactive API docs load Swagger UI from a CDN; everything else gets the strict policy.
DOCS_PATHS = ("/docs", "/redoc")


class SecurityHeaders(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        response = await call_next(request)
        headers = response.headers
        headers.setdefault("X-Content-Type-Options", "nosniff")
        headers.setdefault("Referrer-Policy", "no-referrer")
        headers.setdefault("X-Frame-Options", "DENY")
        headers.setdefault("Cross-Origin-Opener-Policy", "same-origin")
        headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        if not request.url.path.startswith(DOCS_PATHS):
            headers.setdefault("Content-Security-Policy", PORTAL_CSP)
        return response


def portal_dir() -> Path | None:
    """Where the built portal is, if this install has one (``LYKOI_PORTAL_DIR``)."""
    configured = os.environ.get("LYKOI_PORTAL_DIR")
    directory = Path(configured) if configured else DEFAULT_DIR
    return directory if (directory / "index.html").is_file() else None


def _file(root: Path, path: str) -> Path | None:
    candidate = (root / path).resolve()
    return candidate if candidate.is_relative_to(root) and candidate.is_file() else None


def install(app: FastAPI, directory: Path | None) -> None:
    """Add the security headers and, with a built portal, serve it for unmatched GETs.

    The portal answers only when no API route matched, so it never shadows the API,
    and paths under /v1 keep their 404 problem.
    """
    app.add_middleware(SecurityHeaders)
    if directory is None:
        return
    root = directory.resolve()
    index = root / "index.html"
    not_found = app.router.default

    async def fallback(scope: Scope, receive: Receive, send: Send) -> None:
        path = scope.get("path", "")
        if scope["type"] != "http" or scope.get("method") not in ("GET", "HEAD"):
            await not_found(scope, receive, send)
            return
        if path == "/v1" or path.startswith("/v1/"):
            await not_found(scope, receive, send)
            return
        found = _file(root, path.lstrip("/")) if path != "/" else None
        if found is not None:
            # Built assets carry a content hash in their names: cache them for good.
            immutable = found.parent == root / "assets"
            cache = "public, max-age=31536000, immutable" if immutable else "no-cache"
            response = FileResponse(found, headers={"Cache-Control": cache})
        else:
            response = FileResponse(index, headers={"Cache-Control": "no-cache"})
        await response(scope, receive, send)

    app.router.default = fallback
