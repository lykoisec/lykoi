# SPDX-License-Identifier: AGPL-3.0-or-later
"""PostgreSQL fixtures. Tests that need a database are skipped without one.

Set LYKOI_TEST_DATABASE_URL to an admin URL, for example
postgresql+psycopg://lykoi:test@127.0.0.1:55432/lykoi. Each test session
creates its own database and drops it at the end.
"""

import os
import uuid
from collections.abc import Iterator

import pytest
from sqlalchemy import Engine, create_engine, text
from sqlalchemy.engine import make_url

from lykoi.core.db.migrate import upgrade

ADMIN_URL = os.environ.get("LYKOI_TEST_DATABASE_URL")


def _temporary_database() -> Iterator[str]:
    if not ADMIN_URL:
        pytest.skip("LYKOI_TEST_DATABASE_URL is not set")
    name = f"lykoi_test_{uuid.uuid4().hex[:12]}"
    admin = create_engine(ADMIN_URL, isolation_level="AUTOCOMMIT")
    with admin.connect() as conn:
        conn.execute(text(f'CREATE DATABASE "{name}"'))
    try:
        yield make_url(ADMIN_URL).set(database=name).render_as_string(hide_password=False)
    finally:
        with admin.connect() as conn:
            conn.execute(text(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)'))
        admin.dispose()


@pytest.fixture(scope="session")
def empty_database_url() -> Iterator[str]:
    """URL of a fresh, empty database for this test session."""
    yield from _temporary_database()


@pytest.fixture
def fresh_database_url() -> Iterator[str]:
    """A database of its own for one test, migrated to the latest schema.

    For tests that count entities: entities are shared by strong identifier,
    so other tests' data would change the counts.
    """
    for url in _temporary_database():
        upgrade(url)
        yield url


@pytest.fixture(scope="session")
def database_url(empty_database_url: str) -> str:
    """A session database migrated to the latest schema."""
    upgrade(empty_database_url)
    return empty_database_url


@pytest.fixture
def engine(database_url: str) -> Iterator[Engine]:
    eng = create_engine(database_url)
    yield eng
    eng.dispose()
