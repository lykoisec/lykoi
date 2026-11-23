# SPDX-License-Identifier: AGPL-3.0-or-later
"""Resolve state findings a full collection no longer sees (ADR 0010).

A vulnerability that was patched or a check that now passes stops being reported.
Only connectors that read the whole state of their source in every collection
(``ApiSource.full_state``) may resolve by absence; a partial read would resolve
findings that are still there. Events (alerts) are never resolved this way.
"""

import uuid
from collections.abc import Collection
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import exists, func, update
from sqlalchemy.ext.asyncio import AsyncSession

from lykoi.connectors.sdk import INDICATOR_TYPE
from lykoi.core.db.models import Finding, FindingEntity

# A failed check's title says what is wrong ("Failed: root account has MFA enabled");
# once it is fixed, the check's own name, which says what should be true, reads right.
_CHECK_NAME = func.nullif(Finding.ocsf[("compliance", "checks", "0", "name")].astext, "")
RESOLVED_TITLE = func.coalesce(_CHECK_NAME, Finding.title)
RESOLVED_PROBLEM_TITLE = func.coalesce(_CHECK_NAME, Finding.problem_title)


def is_state(ocsf: dict[str, Any]) -> bool:
    """Compliance findings, findings about vulnerabilities and indicator matches (open
    while a feed lists the indicator, ADR 0017) describe a state."""
    types = (ocsf.get("finding_info") or {}).get("types") or []
    return (
        int(ocsf.get("class_uid", 0)) == 2003
        or bool(ocsf.get("vulnerabilities"))
        or INDICATOR_TYPE in types
    )


async def resolve_missing(
    session: AsyncSession,
    source_id: uuid.UUID,
    *,
    collected_since: datetime,
    job_id: uuid.UUID,
    entities: Collection[uuid.UUID] | None = None,
) -> int:
    """Resolve the source's open state findings that the collection started at
    ``collected_since`` did not see. Returns how many were resolved.

    With ``entities``, only findings on those entities: an imported file is the
    whole state of the entities it names, not of its source (ADR 0011).
    """
    conditions = [
        Finding.source_id == source_id,
        Finding.state.is_(True),
        Finding.status.in_(("new", "in_progress")),
        (Finding.last_collected_at.is_(None)) | (Finding.last_collected_at < collected_since),
    ]
    if entities is not None:
        if not entities:
            return 0
        conditions.append(
            exists().where(
                FindingEntity.finding_id == Finding.id,
                FindingEntity.finding_time == Finding.time,
                FindingEntity.entity_id.in_(list(entities)),
            )
        )
    result = await session.execute(
        update(Finding)
        .where(*conditions)
        .values(
            status="resolved",
            resolved_at=datetime.now(UTC),
            resolved_job_id=job_id,
            title=RESOLVED_TITLE,
            problem_title=RESOLVED_PROBLEM_TITLE,
        )
    )
    await session.commit()
    return int(result.rowcount)  # type: ignore[attr-defined]
