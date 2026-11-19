# SPDX-License-Identifier: AGPL-3.0-or-later
"""API configuration from environment variables (``LYKOI_*``)."""

from functools import lru_cache

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="LYKOI_", extra="ignore")

    database_url: str
    """PostgreSQL URL. ``postgresql://`` is accepted and uses the psycopg driver."""

    @field_validator("database_url")
    @classmethod
    def _psycopg_driver(cls, value: str) -> str:
        for prefix in ("postgresql://", "postgres://"):
            if value.startswith(prefix):
                return "postgresql+psycopg://" + value.removeprefix(prefix)
        return value


@lru_cache
def get_settings() -> Settings:
    return Settings()  # values come from the environment
