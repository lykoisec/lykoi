# SPDX-License-Identifier: AGPL-3.0-or-later
"""Build a connector for a configured source, and record how its runs go."""

import uuid
from datetime import datetime

from sqlalchemy import func, update
from sqlalchemy.ext.asyncio import AsyncSession

from lykoi.connectors.sdk import Connector
from lykoi.core import connectors
from lykoi.core.db.models import Source
from lykoi.core.secrets import decrypt


class SourceError(RuntimeError):
    """The source cannot be used as configured. The message is safe to show."""


def build(source: Source) -> Connector:
    cls = connectors.get(source.connector)
    if cls is None:
        raise SourceError(f"The {source.connector} connector is not installed.")
    secrets = decrypt(source.secrets_encrypted) if source.secrets_encrypted else {}
    try:
        return cls.build(source.config, secrets)
    except ValueError as error:
        raise SourceError(f"The {source.connector} settings are not valid.") from error


async def record_run(
    session: AsyncSession,
    source_id: uuid.UUID,
    *,
    started: datetime,
    ok: bool,
    detail: str,
) -> None:
    values: dict[str, object] = {
        "status": "ok" if ok else "error",
        "status_detail": detail[:2000],
        "last_run_at": started,
        "updated_at": func.now(),
    }
    if ok:
        values["last_success_at"] = started
        # The tool answers again: live passes go back to their pace (ADR 0021).
        values["live_error"] = None
    await session.execute(update(Source).where(Source.id == source_id).values(values))
    await session.commit()
