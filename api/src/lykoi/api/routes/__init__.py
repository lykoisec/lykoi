# SPDX-License-Identifier: AGPL-3.0-or-later
"""All /v1 routes (ADR 0005).

Each route spells its full path (``/v1/...``) instead of relying on a router
prefix, so the matched route template, which the audit log records, is
complete.
"""

from fastapi import APIRouter

from lykoi.api.problems import ERROR_RESPONSES
from lykoi.api.routes import (
    audit_log,
    entities,
    findings,
    incidents,
    me,
    posture,
    runner,
    sessions,
    sources,
    tokens,
)

router = APIRouter(responses=ERROR_RESPONSES)
for module in (
    entities,
    findings,
    incidents,
    posture,
    sources,
    runner,
    tokens,
    audit_log,
    me,
    sessions,
):
    router.include_router(module.router)
