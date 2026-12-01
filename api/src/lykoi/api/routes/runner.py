# SPDX-License-Identifier: AGPL-3.0-or-later
"""Routes for managed runners (ADR 0003, ADR 0006).

A runner token serves every enabled source of its connector.
"""

import uuid
from datetime import UTC, datetime, timedelta
from typing import Annotated

from fastapi import APIRouter, File, HTTPException, Request, Response, UploadFile
from sqlalchemy import or_, select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from lykoi.api.db import Session
from lykoi.api.routes.common import Runner, SourcesRead
from lykoi.api.routes.sources import max_import_bytes, store_upload
from lykoi.api.schemas import ImportOut, JobOut, JobStatusUpdate, RunnerOut, RunnerStateUpdate
from lykoi.api.security import Principal
from lykoi.connectors.sdk import ManagedSource
from lykoi.core import connectors, jobs
from lykoi.core.db.models import ApiToken, Job, ScanWindow, Source
from lykoi.core.sources import record_run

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
            problem=token.runner_problem,
            checked_at=token.runner_checked_at,
        )
    for name, cls in connectors.available().items():
        if issubclass(cls, ManagedSource) and name not in runners:
            runners[name] = RunnerOut(connector=name, state="no_token")
    return [runners[name] for name in sorted(runners)]


@router.post("/v1/runner/state", status_code=204, response_class=Response)
async def report_runner_state(body: RunnerStateUpdate, principal: Runner, session: Session) -> None:
    """Say whether this runner's tool can work where it runs (RunnerSpec.check).

    The portal shows the problem next to the runner, before a scan fails on it.
    """
    if not principal.connector:
        raise HTTPException(403, "This runner token is not bound to a connector.")
    await session.execute(
        update(ApiToken)
        .where(ApiToken.id == principal.token_id)
        .values(runner_problem=body.problem, runner_checked_at=datetime.now(UTC))
    )
    await session.commit()


def _lease() -> datetime:
    return datetime.now(UTC) + jobs.RUNNER_LEASE


async def _runner_job(session: Session, job_id: uuid.UUID, principal: Principal) -> Job:
    """A running job of this runner's connector, or 404: runners see nothing else."""
    job = await session.get(Job, job_id)
    source = await session.get(Source, job.source_id) if job else None
    if (
        job is None
        or source is None
        or job.kind != "run"
        or source.connector != principal.connector
        or job.status != "running"
        or "import_id" in job.params
    ):
        raise HTTPException(404, "There is no running job with that ID for this runner.")
    return job


@router.post(
    "/v1/runner/jobs/next",
    response_model=None,
    responses={200: {"model": JobOut}, 204: {"description": "No job waiting."}},
)
async def claim_next_job(principal: Runner, session: Session) -> JobOut | Response:
    """Claim the next queued run for any enabled managed source of this runner's connector.

    The job holds a lease (ADR 0013): report `running` at least every few minutes, then
    push the results or report `failed`. A job whose lease runs out is queued again.
    """
    if not principal.connector:
        raise HTTPException(403, "This runner token is not bound to a connector.")
    job = await jobs.claim(
        session,
        f"runner:{principal.name}",
        jobs.for_runner(principal.connector),
        lock=jobs.RUNNER_LEASE,
    )
    if job is None:
        return Response(status_code=204)
    return JobOut.model_validate(job, from_attributes=True)


@router.post("/v1/runner/jobs/{job_id}/status", status_code=204, response_class=Response)
async def report_job_status(
    job_id: uuid.UUID, body: JobStatusUpdate, principal: Runner, session: Session
) -> None:
    """`running` extends the job's lease while the tool works; `failed` ends it with the reason."""
    job = await _runner_job(session, job_id, principal)
    if body.status == "running":
        job.locked_until = _lease()
        if body.addresses:
            await _scan_window(session, job, [str(a) for a in body.addresses])
        await session.commit()
        return
    detail = f"The scan failed: {body.error or 'the runner gave no reason.'}"
    started = job.started_at or datetime.now(UTC)
    source_id = job.source_id
    await record_run(session, source_id, started=started, ok=False, detail=detail[:4000])
    await jobs.finish(session, job.id, error=detail)


@router.post("/v1/runner/jobs/{job_id}/results", status_code=202)
async def push_job_results(
    job_id: uuid.UUID,
    file: Annotated[UploadFile, File(description="The tool's results file, gzip allowed.")],
    principal: Runner,
    session: Session,
    request: Request,
) -> ImportOut:
    """Push the tool's output for a job. The worker parses it under the same job (ADR 0013),
    through the same parser as an upload."""
    job = await _runner_job(session, job_id, principal)
    imported = await store_upload(session, job.source_id, file, max_import_bytes(request))
    imported.job_id = job.id
    job.params = {**job.params, "import_id": str(imported.id)}
    job.status = "queued"
    job.locked_by = None
    job.locked_until = None
    job.run_after = datetime.now(UTC)
    await session.commit()
    await session.refresh(imported)
    return ImportOut.model_validate(imported, from_attributes=True)


async def _scan_window(session: AsyncSession, job: Job, addresses: list[str]) -> None:
    """Record where this run probes from (ADR 0022): the runner's own addresses, and
    those the source names for scans behind NAT."""
    source = await session.get(Source, job.source_id)
    config = source.config if source is not None else {}
    configured = [str(a) for a in (config.get("scanner_addresses") or [])]
    started = job.started_at or datetime.now(UTC)
    for address in dict.fromkeys([*addresses, *configured]):
        await session.execute(
            pg_insert(ScanWindow)
            .values(job_id=job.id, address=address, source_id=job.source_id, started_at=started)
            .on_conflict_do_nothing()
        )
