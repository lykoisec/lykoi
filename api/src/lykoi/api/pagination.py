# SPDX-License-Identifier: AGPL-3.0-or-later
"""Opaque cursors for keyset pagination (ADR 0005)."""

import base64
import json
from typing import Any

from fastapi import HTTPException
from sqlalchemy import Select, func, select
from sqlalchemy.ext.asyncio import AsyncSession


def encode(values: list[Any]) -> str:
    return base64.urlsafe_b64encode(json.dumps(values, default=str).encode()).decode().rstrip("=")


def decode(cursor: str | None, length: int) -> list[Any] | None:
    if cursor is None:
        return None
    try:
        padded = cursor + "=" * (-len(cursor) % 4)
        values = json.loads(base64.urlsafe_b64decode(padded.encode()))
    except ValueError as error:
        raise HTTPException(400, "The cursor is not valid. Start again without it.") from error
    if not isinstance(values, list) or len(values) != length:
        raise HTTPException(400, "The cursor is not valid. Start again without it.")
    return values


async def count_of(session: AsyncSession, query: Select[*tuple[Any, ...]]) -> int:
    """How many rows ``query`` returns, ignoring its order and limit (gap G2)."""
    subquery = query.order_by(None).limit(None).subquery()
    return int(await session.scalar(select(func.count()).select_from(subquery)) or 0)
