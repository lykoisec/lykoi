# SPDX-License-Identifier: AGPL-3.0-or-later
"""Resolve state findings a full collection no longer sees (ADR 0010).

A vulnerability that was patched or a check that now passes stops being reported.
Only connectors that read the whole state of their source in every collection
(``ApiSource.full_state``) may resolve by absence; a partial read would resolve
findings that are still there. Events (alerts) are never resolved this way.
"""

import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import update
from sqlalchemy.ext.asyncio import AsyncSession

from lykoi.core.db.models import Finding


def is_state(ocsf: dict[str, Any]) -> bool:
    """Compliance findings and findings about vulnerabilities describe a state."""
    return int(ocsf.get("class_uid", 0)) == 2003 or bool(ocsf.get("vulnerabilities"))


async def resolve_missing(
    session: AsyncSession, source_id: uuid.UUID, *, collected_since: datetime, job_id: uuid.UUID
) -> int:
    """Resolve the source's open state findings that the collection started at
    ``collected_since`` did not see. Returns how many were resolved."""
    result = await session.execute(
        update(Finding)
        .where(
            Finding.source_id == source_id,
            Finding.state.is_(True),
            Finding.status.in_(("new", "in_progress")),
            (Finding.last_collected_at.is_(None)) | (Finding.last_collected_at < collected_since),
        )
        .values(status="resolved", resolved_at=datetime.now(UTC), resolved_job_id=job_id)
    )
    await session.commit()
    return int(result.rowcount)  # type: ignore[attr-defined]
