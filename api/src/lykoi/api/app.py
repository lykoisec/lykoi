# SPDX-License-Identifier: AGPL-3.0-or-later
"""FastAPI application factory."""

import re
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from importlib import metadata
from pathlib import Path
from typing import Literal

from fastapi import FastAPI, Request, Response
from pydantic import BaseModel, Field, ValidationError

from lykoi.api import audit, portal, problems
from lykoi.api.db import make_engine, sessionmaker_for
from lykoi.api.routes import router as v1_router
from lykoi.api.routes.sources import max_import_bytes, too_large
from lykoi.api.settings import Settings


class Health(BaseModel):
    """Liveness of the API process."""

    status: Literal["ok"]
    version: str = Field(description="The running Lykoi version.")


def _version() -> str:
    try:
        return metadata.version("lykoi-api")
    except metadata.PackageNotFoundError:  # pragma: no cover - running from a source tree
        return "unknown"


VERSION = _version()


# Multipart framing around the file: boundaries, headers, the file name.
_MULTIPART_OVERHEAD = 64 * 1024
NextHandler = Callable[[Request], Awaitable[Response]]
_IMPORT_PATH = re.compile(r"^/v1/(sources/[^/]+/imports|runner/jobs/[^/]+/results)$")


def install_upload_limit(app: FastAPI) -> None:
    """Refuse an oversized import before reading it, when the client says its size.

    The route also counts bytes as they arrive, for uploads without Content-Length.
    """

    @app.middleware("http")
    async def _limit(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        if request.method == "POST" and _IMPORT_PATH.match(request.url.path):
            limit = max_import_bytes(request)
            declared = request.headers.get("content-length", "")
            if declared.isdigit() and int(declared) > limit + _MULTIPART_OVERHEAD:
                return problems.problem_response(413, too_large(limit))
        return await call_next(request)


def _settings_from_env() -> Settings | None:
    try:
        return Settings()  # values come from the environment
    except ValidationError:
        return None  # no database configured: /health and the schema still work


def create_app(
    settings: Settings | None = None, portal_directory: Path | Literal["auto"] | None = "auto"
) -> FastAPI:
    """Build the Lykoi API application.

    Without settings, they are read from the environment. Without a database
    URL the app still serves ``/health`` and its OpenAPI schema; every other
    route answers 503. The built portal is served from ``portal_directory``
    (by default ``LYKOI_PORTAL_DIR`` or ``/opt/lykoi/portal``) when it exists.
    """
    settings = settings or _settings_from_env()
    engine = make_engine(settings.database_url) if settings else None

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        yield
        if engine is not None:
            await engine.dispose()

    app = FastAPI(
        title="Lykoi API",
        version=VERSION,
        summary="The context layer for your open source security stack.",
        license_info={"name": "AGPL-3.0-or-later", "identifier": "AGPL-3.0-or-later"},
        lifespan=lifespan,
    )
    app.state.sessionmaker = sessionmaker_for(engine) if engine else None
    app.state.settings = settings

    problems.install(app)
    audit.install(app)
    install_upload_limit(app)

    @app.get("/health", tags=["health"])
    def health() -> Health:
        """Report that the API process is up, and its version. Requires no authentication."""
        return Health(status="ok", version=VERSION)

    app.include_router(v1_router)
    # Last: the portal's catch-all route must not shadow the API.
    portal.install(app, portal.portal_dir() if portal_directory == "auto" else portal_directory)
    return app


app = create_app()
