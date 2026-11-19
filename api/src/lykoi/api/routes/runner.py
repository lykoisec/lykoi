# SPDX-License-Identifier: AGPL-3.0-or-later
"""Routes for managed runners (ADR 0003). Runner tokens see only their own source."""

import uuid
from typing import Annotated

from fastapi import APIRouter, File, Response, UploadFile

from lykoi.api.problems import not_implemented
from lykoi.api.routes.common import Runner
from lykoi.api.schemas import ImportOut, JobOut, JobStatusUpdate

router = APIRouter(tags=["runners"])


@router.post(
    "/v1/runner/jobs/next",
    response_model=None,
    responses={200: {"model": JobOut}, 204: {"description": "No job waiting."}},
)
async def claim_next_job(principal: Runner) -> JobOut | Response:
    """Claim the next queued job for this runner's source, if any."""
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
