# SPDX-License-Identifier: AGPL-3.0-or-later
"""FastAPI application factory."""

from typing import Literal

from fastapi import FastAPI
from pydantic import BaseModel


class Health(BaseModel):
    """Liveness of the API process."""

    status: Literal["ok"]


def create_app() -> FastAPI:
    """Build the Lykoi API application."""
    app = FastAPI(
        title="Lykoi API",
        version="0.0.0",
        license_info={
            "name": "AGPL-3.0-or-later",
            "identifier": "AGPL-3.0-or-later",
        },
    )

    @app.get("/health", tags=["health"])
    def health() -> Health:
        """Report that the API process is up. Requires no authentication."""
        return Health(status="ok")

    return app


app = create_app()
