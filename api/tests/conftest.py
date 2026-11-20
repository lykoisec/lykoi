# SPDX-License-Identifier: AGPL-3.0-or-later
"""API fixtures: an app on the session database and helpers to mint tokens."""

import os
import uuid
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, insert, select
from sqlalchemy.orm import Session

from lykoi.api.app import create_app
from lykoi.api.security import generate_token
from lykoi.api.settings import Settings
from lykoi.core.db.models import ApiToken, AuditEntry, Source
from lykoi.core.secrets import generate_key

MakeToken = Callable[..., str]

# Source credentials are encrypted with this key in API tests.
os.environ.setdefault("LYKOI_SECRET_KEY", generate_key())


@pytest.fixture
def client(database_url: str) -> Iterator[TestClient]:
    with TestClient(create_app(Settings(database_url=database_url))) as test_client:
        yield test_client


@pytest.fixture
def make_token(database_url: str) -> Iterator[MakeToken]:
    engine = create_engine(database_url)

    def _make(
        *scopes: str,
        kind: str = "user",
        revoked: bool = False,
        expired: bool = False,
    ) -> str:
        token = generate_token()
        now = datetime.now(UTC)
        with Session(engine) as session:
            source_id = None
            if kind == "runner":
                source_id = uuid.uuid4()
                session.execute(
                    insert(Source).values(
                        id=source_id,
                        connector="prowler",
                        name=f"prowler-{source_id}",
                        mode="managed",
                    )
                )
            session.add(
                ApiToken(
                    name="test",
                    kind=kind,
                    token_hash=token.digest,
                    prefix=token.prefix,
                    scopes=list(scopes),
                    source_id=source_id,
                    revoked_at=now if revoked else None,
                    expires_at=now - timedelta(minutes=1) if expired else None,
                )
            )
            session.commit()
        return token.plain

    yield _make
    engine.dispose()


@pytest.fixture
def audit_rows(database_url: str) -> Callable[[], list[AuditEntry]]:
    def _rows() -> list[AuditEntry]:
        engine = create_engine(database_url)
        with Session(engine) as session:
            rows = list(session.scalars(select(AuditEntry).order_by(AuditEntry.id)))
        engine.dispose()
        return rows

    return _rows
