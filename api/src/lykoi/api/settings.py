# SPDX-License-Identifier: AGPL-3.0-or-later
"""API configuration from environment variables (``LYKOI_*``)."""

from functools import lru_cache

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from lykoi.core.db import normalise_url


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="LYKOI_", extra="ignore")

    database_url: str
    """PostgreSQL URL. ``postgresql://`` is accepted and uses the psycopg driver."""

    @field_validator("database_url")
    @classmethod
    def _psycopg_driver(cls, value: str) -> str:
        return normalise_url(value)


@lru_cache
def get_settings() -> Settings:
    return Settings()  # values come from the environment
