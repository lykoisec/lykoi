# SPDX-License-Identifier: AGPL-3.0-or-later
"""Routes for managed runners (ADR 0003, ADR 0006).

A runner token serves every enabled source of its connector.
"""

import uuid
from datetime import UTC, datetime, timedelta
from typing import Annotated

from fastapi import APIRouter, File, Response, UploadFile
from sqlalchemy import or_, select

from lykoi.api.db import Session
from lykoi.api.problems import not_implemented
from lykoi.api.routes.common import Runner, SourcesRead
from lykoi.api.schemas import ImportOut, JobOut, JobStatusUpdate, RunnerOut
from lykoi.connectors.sdk import ManagedSource
from lykoi.core import connectors
from lykoi.core.db.models import ApiToken

router = APIRouter(tags=["runners"])

# An idle runner polls for jobs every few seconds, so a longer silence means it is not running.
CONNECTED_WITHIN = timedelta(minutes=2)


@router.get("/v1/runners")
async def list_runners(principal: SourcesRead, session: Session) -> list[RunnerOut]:
    """Runners by connector, and whether each is running, from its token's last call (G15).

    Connectors that run scanners but have no runner token are listed as `no_token`.
    """
    now = datetime.now(UTC)
    tokens = (
        await session.scalars(
            select(ApiToken)
            .where(
                ApiToken.kind == "runner",
                ApiToken.revoked_at.is_(None),
                or_(ApiToken.expires_at.is_(None), ApiToken.expires_at > now),
            )
            .order_by(ApiToken.last_used_at.desc().nulls_last(), ApiToken.created_at.desc())
        )
    ).all()
    runners: dict[str, RunnerOut] = {}
    for token in tokens:
        if token.connector is None or token.connector in runners:
            continue  # the most recently used token speaks for its connector
        seen = token.last_used_at
        runners[token.connector] = RunnerOut(
            connector=token.connector,
            state="connected" if seen and now - seen <= CONNECTED_WITHIN else "not_running",
            last_seen_at=seen,
            token_id=token.id,
            token_name=token.name,
        )
    for name, cls in connectors.available().items():
        if issubclass(cls, ManagedSource) and name not in runners:
            runners[name] = RunnerOut(connector=name, state="no_token")
    return [runners[name] for name in sorted(runners)]


@router.post(
    "/v1/runner/jobs/next",
    response_model=None,
    responses={200: {"model": JobOut}, 204: {"description": "No job waiting."}},
)
async def claim_next_job(principal: Runner) -> JobOut | Response:
    """Claim the next queued job for any enabled source of this runner's connector, if any."""
    raise not_implemented()


@router.post("/v1/runner/jobs/{job_id}/status", status_code=204, response_class=Response)
async def report_job_status(job_id: uuid.UUID, body: JobStatusUpdate, principal: Runner) -> None:
    """Report that a job started or failed."""
    raise not_implemented()


@router.post("/v1/runner/jobs/{job_id}/results", status_code=202)
async def push_job_results(
    job_id: uuid.UUID,
    file: Annotated[UploadFile, File(description="The tool's results file.")],
    principal: Runner,
) -> ImportOut:
    """Push the tool's output for a job. It goes through the same parser as an import."""
    raise not_implemented()
