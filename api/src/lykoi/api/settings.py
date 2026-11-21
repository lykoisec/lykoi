# SPDX-License-Identifier: AGPL-3.0-or-later
"""API configuration from environment variables (``LYKOI_*``)."""

from functools import lru_cache

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from lykoi.core.db import normalise_url
from lykoi.core.imports import DEFAULT_MAX_BYTES


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="LYKOI_", extra="ignore")

    database_url: str
    """PostgreSQL URL. ``postgresql://`` is accepted and uses the psycopg driver."""

    session_idle_minutes: int = Field(default=120, ge=5)
    """A portal session ends after this long without use (ADR 0008)."""

    session_max_hours: int = Field(default=12, ge=1)
    """A portal session ends this long after sign-in, used or not."""

    session_cookie_secure: bool = True
    """Mark the session cookie ``Secure``. Only turn off for a lab reached over plain HTTP."""

    import_max_bytes: int = Field(default=DEFAULT_MAX_BYTES, ge=1024)
    """Largest results file the API accepts, as uploaded (gzip counts compressed). ADR 0011."""

    @field_validator("database_url")
    @classmethod
    def _psycopg_driver(cls, value: str) -> str:
        return normalise_url(value)


@lru_cache
def get_settings() -> Settings:
    return Settings()  # values come from the environment
