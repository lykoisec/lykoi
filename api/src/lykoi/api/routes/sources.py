# SPDX-License-Identifier: AGPL-3.0-or-later
"""Connectors, sources, runs and imports (ADR 0003)."""

import asyncio
import hashlib
import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any

from fastapi import APIRouter, File, HTTPException, Request, Response, UploadFile
from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.version import InvalidVersion, Version
from pydantic import ValidationError
from sqlalchemy import func, literal, select, tuple_
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from lykoi.api.db import Session
from lykoi.api.pagination import count_of, decode, encode
from lykoi.api.routes.common import Count, Cursor, Limit, SourcesRead, SourcesWrite
from lykoi.api.schemas import (
    ConnectionTest,
    ConnectorOut,
    EnrolmentCommandOut,
    EnrolmentOut,
    ImportOut,
    JobOut,
    Page,
    SourceCreate,
    SourceLive,
    SourceOut,
    SourceProgress,
    SourceUpdate,
)
from lykoi.connectors.sdk import (
    ApiSource,
    CheckCode,
    CheckFailed,
    Connector,
    FileSource,
    IngestMode,
    ManagedSource,
)
from lykoi.core import connectors, jobs, schedule
from lykoi.core.db.models import Import, Job, Source
from lykoi.core.imports import CHUNK_BYTES, DEFAULT_MAX_BYTES, PostgresStore
from lykoi.core.retention import Policy, forget_source
from lykoi.core.secrets import SecretKeyError, decrypt, encrypt
from lykoi.core.sources import SourceError, build

router = APIRouter(tags=["sources"])

ResultsFile = Annotated[UploadFile, File(description="Results file from the tool, as it wrote it.")]

CHECK_TIMEOUT = 20.0


ACTIVE = ("queued", "running")
# A live pass every 30 s (ADR 0021) is not a run: it never shows as one.
RUNS = Job.kind != "live"


async def _progress(
    session: AsyncSession, source_ids: list[uuid.UUID]
) -> dict[uuid.UUID, SourceProgress]:
    """For each source with work under way: the round of jobs that started with the oldest
    unfinished one, how far it got, and about how long is left."""
    if not source_ids:
        return {}
    starts = dict(
        (
            await session.execute(
                select(Job.source_id, func.min(Job.created_at))
                .where(Job.source_id.in_(source_ids), Job.status.in_(ACTIVE), RUNS)
                .group_by(Job.source_id)
            )
        ).all()
    )
    found: dict[uuid.UUID, SourceProgress] = {}
    now = datetime.now(UTC)
    for source_id, since in starts.items():
        jobs = (
            await session.scalars(
                select(Job).where(Job.source_id == source_id, Job.created_at >= since, RUNS)
            )
        ).all()
        left: list[float] = []
        for job in jobs:
            if job.status not in ACTIVE:
                continue
            before = (
                await session.execute(
                    select(Job.started_at, Job.finished_at)
                    .where(
                        Job.source_id == source_id,
                        Job.status == "succeeded",
                        RUNS,
                        Job.params == job.params,
                        Job.created_at < since,
                    )
                    .order_by(Job.finished_at.desc())
                    .limit(1)
                )
            ).first()
            if before is None or before[0] is None or before[1] is None:
                left = []
                break
            took = (before[1] - before[0]).total_seconds()
            ran = (now - job.started_at).total_seconds() if job.started_at else 0.0
            left.append(max(took - ran, 0.0))
        found[source_id] = SourceProgress(
            done=sum(1 for j in jobs if j.status not in ACTIVE),
            running=sum(1 for j in jobs if j.status == "running"),
            waiting=sum(1 for j in jobs if j.status == "queued"),
            total=len(jobs),
            seconds_left=round(max(left)) if left else None,
        )
    return found


def _expire_at(source: Source) -> datetime | None:
    """When retention starts removing what this source reported, unless it reports again."""
    if source.demo or source.last_success_at is None:
        return None
    return source.last_success_at + timedelta(days=Policy.from_env().unchecked_days)


def _out(source: Source, progress: SourceProgress | None = None) -> SourceOut:
    return SourceOut.model_validate(
        {
            "id": source.id,
            "connector": source.connector,
            "name": source.name,
            "mode": source.mode,
            "enabled": source.enabled,
            "demo": source.demo,
            "status": source.status,
            "status_detail": source.status_detail,
            "schedule": source.schedule,
            "last_run_at": source.last_run_at,
            "last_success_at": source.last_success_at,
            "findings_expire_at": _expire_at(source),
            "config": source.config,
            "secrets_stored": source.secrets_encrypted is not None,
            "live": _live(source),
            "progress": progress,
        }
    )


def _live(source: Source) -> SourceLive | None:
    cls = connectors.get(source.connector)
    every = getattr(cls, "live_seconds", None) if source.mode == "connect" else None
    if not every:
        return None
    return SourceLive(
        every_seconds=every, last_success_at=source.live_success_at, error=source.live_error
    )


def _check_targets(cls: type, config: dict[str, Any]) -> None:
    """A managed source must give its runner something to scan (ADR 0013)."""
    if issubclass(cls, ManagedSource) and not cls.job_params(config):
        raise HTTPException(422, "A managed source needs at least one target to scan.")


def _job_out(job: Job) -> JobOut:
    return JobOut.model_validate(job, from_attributes=True)


def _validate(
    connector_name: str, config: dict[str, Any], secrets: dict[str, str] | None
) -> dict[str, Any]:
    """Check settings with the connector's models. Returns the normalised config."""
    cls = connectors.get(connector_name)
    if cls is None:
        raise HTTPException(422, f"There is no installed connector called {connector_name}.")
    try:
        validated = cls.config_model.model_validate(config)
        if secrets is not None:
            cls.secrets_model.model_validate(secrets)
    except ValidationError as error:
        fields = ", ".join(".".join(str(p) for p in e["loc"]) or "(root)" for e in error.errors())
        raise HTTPException(
            422, f"The {connector_name} settings are not valid: {fields}."
        ) from error
    return validated.model_dump(mode="json", exclude_unset=True)


def _encrypt(secrets: dict[str, str]) -> str:
    try:
        return encrypt(secrets)
    except SecretKeyError as error:
        raise HTTPException(503, str(error)) from error


def _not_demo(source: Source) -> None:
    if source.demo:
        raise HTTPException(
            409, "This is a demo source: there is no tool behind it to read or scan."
        )


async def _get(session: Session, source_id: uuid.UUID) -> Source:
    source = await session.get(Source, source_id)
    if source is None:
        raise HTTPException(404, "There is no source with that ID.")
    return source


@router.get("/v1/connectors")
async def list_connectors(principal: SourcesRead, request: Request) -> list[ConnectorOut]:
    """Connectors installed in this Lykoi, with the ingest modes each supports and,
    for Import, the command that writes the file and the upload limit."""
    limit = max_import_bytes(request)
    return [
        ConnectorOut(
            name=name,
            display_name=cls.info.display_name or name,
            description=cls.info.description,
            version=cls.info.version,
            supported_source_versions=cls.info.supported_source_versions,
            modes=sorted(cls.modes()),
            config_schema=cls.config_model.model_json_schema(),
            secrets_schema=cls.secrets_model.model_json_schema(),
            import_command=(cls.file_command or None) if issubclass(cls, FileSource) else None,
            max_upload_bytes=limit if IngestMode.IMPORT in cls.modes() else None,
            enrolment=cls.enrolment is not Connector.enrolment,
        )
        for name, cls in connectors.available().items()
    ]


@router.get("/v1/sources")
async def list_sources(
    principal: SourcesRead,
    session: Session,
    count: Count = False,
    limit: Limit = 50,
    cursor: Cursor = None,
) -> Page[SourceOut]:
    """Configured sources and their status, by name."""
    query = select(Source)
    total = await count_of(session, query) if count else None
    after = decode(cursor, 2)
    if after:
        query = query.where(
            tuple_(Source.name, Source.id) > tuple_(literal(after[0]), literal(uuid.UUID(after[1])))
        )
    rows = list(
        (await session.scalars(query.order_by(Source.name, Source.id).limit(limit + 1))).all()
    )
    more = len(rows) > limit
    rows = rows[:limit]
    progress = await _progress(session, [s.id for s in rows])
    return Page(
        total=total,
        items=[_out(s, progress.get(s.id)) for s in rows],
        next_cursor=encode([rows[-1].name, str(rows[-1].id)]) if more else None,
    )


@router.post("/v1/sources", status_code=201)
async def create_source(body: SourceCreate, principal: SourcesWrite, session: Session) -> SourceOut:
    """Configure a source: connect an existing tool, accept imports, or run a managed scanner."""
    config = _validate(body.connector, body.config, body.secrets)
    cls = connectors.get(body.connector)
    if cls is None:  # already checked by _validate
        raise HTTPException(422, f"There is no installed connector called {body.connector}.")
    if body.mode not in cls.modes():
        supported = ", ".join(sorted(m.value for m in cls.modes()))
        raise HTTPException(
            422, f"The {body.connector} connector supports these modes: {supported}."
        )
    if body.mode is IngestMode.MANAGED:
        _check_targets(cls, config)
    source = Source(
        connector=body.connector,
        name=body.name,
        mode=body.mode.value,
        config=config,
        secrets_encrypted=_encrypt(body.secrets) if body.secrets else None,
        schedule=(body.schedule or schedule.default_for(cls, body.mode.value)).model_dump(),
    )
    session.add(source)
    try:
        await session.commit()
    except IntegrityError as error:
        raise HTTPException(409, "A source with that name already exists.") from error
    await session.refresh(source)
    return _out(source)


@router.get("/v1/sources/{source_id}")
async def get_source(source_id: uuid.UUID, principal: SourcesRead, session: Session) -> SourceOut:
    source = await _get(session, source_id)
    return _out(source, (await _progress(session, [source.id])).get(source.id))


@router.patch("/v1/sources/{source_id}")
async def update_source(
    source_id: uuid.UUID, body: SourceUpdate, principal: SourcesWrite, session: Session
) -> SourceOut:
    """Change a source. Credentials sent replace those with the same name; the rest stay."""
    source = await _get(session, source_id)
    secrets: dict[str, str] | None = None
    if body.secrets is not None:
        try:
            stored = decrypt(source.secrets_encrypted) if source.secrets_encrypted else {}
        except SecretKeyError as error:
            raise HTTPException(503, str(error)) from error
        secrets = {**stored, **body.secrets}
    if body.config is not None or secrets is not None:
        config = _validate(
            source.connector,
            body.config if body.config is not None else source.config,
            secrets,
        )
        if source.mode == IngestMode.MANAGED.value:
            _check_targets(connectors.get(source.connector) or object, config)
        source.config = config
    if secrets is not None:
        source.secrets_encrypted = _encrypt(secrets)
    if body.name is not None:
        source.name = body.name
    if body.enabled is not None:
        source.enabled = body.enabled
    if body.schedule is not None:
        source.schedule = body.schedule.model_dump()
        source.last_scheduled_at = datetime.now(UTC)  # from its next time, not at once
    source.updated_at = func.now()
    try:
        await session.commit()
    except IntegrityError as error:
        raise HTTPException(409, "A source with that name already exists.") from error
    await session.refresh(source)
    return _out(source)


@router.get("/v1/sources/{source_id}/enrolment")
async def get_enrolment(
    source_id: uuid.UUID, principal: SourcesWrite, session: Session
) -> EnrolmentOut:
    """Commands that install the tool's agent on a machine and enrol it, for tools with
    agents (Wazuh). They hold the enrolment password, so they need ``sources:write``."""
    source = await _get(session, source_id)
    try:
        connector = build(source)
    except SourceError as error:
        raise HTTPException(409, str(error)) from error
    enrolment = connector.enrolment()
    if enrolment is None:
        raise HTTPException(404, f"The {source.connector} connector has no agents to enrol.")
    return EnrolmentOut(
        commands=[
            EnrolmentCommandOut(platform=c.platform, language=c.language, command=c.command)
            for c in enrolment.commands
        ],
        notes=list(enrolment.notes),
    )


@router.delete("/v1/sources/{source_id}", status_code=204, response_class=Response)
async def delete_source(source_id: uuid.UUID, principal: SourcesWrite, session: Session) -> None:
    """Remove a source and its findings: what nobody reads any more should not add risk.
    Evidence of an incident still open stays until the incident ends; entities stay until
    retention removes them, as other sources may still report them."""
    source = await _get(session, source_id)
    await forget_source(session, source.id)
    await session.delete(source)
    await session.commit()


@router.post("/v1/sources/{source_id}/test")
async def test_source(
    source_id: uuid.UUID, principal: SourcesWrite, session: Session
) -> ConnectionTest:
    """Check that Lykoi can reach and read the source with its credentials.

    Always answers 200: `ok` and `code` say what happened, `detail` how to fix it.
    """
    source = await _get(session, source_id)
    _not_demo(source)
    supported = ""
    try:
        connector = build(source)
        supported = connector.info.supported_source_versions
        if not isinstance(connector, ApiSource):
            return ConnectionTest(
                ok=True,
                code="not_applicable",
                detail="Files reach this source from uploads or a runner: nothing to reach.",
                supported_source_versions=supported,
            )
        result = await asyncio.wait_for(connector.check(), timeout=CHECK_TIMEOUT)
    except CheckFailed as error:
        return _failed(error.code, str(error), supported)
    except (SourceError, SecretKeyError) as error:
        return _failed("error", str(error), supported)
    except TimeoutError:
        return _failed("unreachable", f"No answer within {CHECK_TIMEOUT:.0f} seconds.", supported)
    except Exception as error:
        return _failed("error", f"{type(error).__name__}: {error}", supported)
    if result.source_version and not _supports(supported, result.source_version):
        return ConnectionTest(
            ok=False,
            code="version_unsupported",
            detail=(
                f"{result.detail} Lykoi supports {connector.info.display_name or source.connector} "
                f"{supported}."
            ),
            source_version=result.source_version,
            supported_source_versions=supported,
        )
    return ConnectionTest(
        ok=True,
        code="ok",
        detail=result.detail,
        source_version=result.source_version,
        supported_source_versions=supported,
    )


def _failed(code: CheckCode, detail: str, supported: str) -> ConnectionTest:
    return ConnectionTest(
        ok=False, code=code, detail=detail[:500], supported_source_versions=supported
    )


def _supports(specifier: str, version: str) -> bool:
    """Whether ``version`` is in ``specifier``. Unparseable versions pass."""
    try:
        return SpecifierSet(specifier).contains(Version(version), prereleases=True)
    except (InvalidSpecifier, InvalidVersion):
        return True


@router.get("/v1/sources/{source_id}/runs")
async def list_runs(
    source_id: uuid.UUID,
    principal: SourcesRead,
    session: Session,
    count: Count = False,
    limit: Limit = 50,
    cursor: Cursor = None,
) -> Page[JobOut]:
    """Runs of a source (collections, scans and imports), newest first, with what each did."""
    await _get(session, source_id)
    query = select(Job).where(Job.source_id == source_id, RUNS)
    total = await count_of(session, query) if count else None
    after = decode(cursor, 2)
    if after:
        created, last_id = datetime.fromisoformat(after[0]), uuid.UUID(after[1])
        query = query.where(
            tuple_(Job.created_at, Job.id) < tuple_(literal(created), literal(last_id))
        )
    rows = list(
        (
            await session.scalars(
                query.order_by(Job.created_at.desc(), Job.id.desc()).limit(limit + 1)
            )
        ).all()
    )
    more = len(rows) > limit
    rows = rows[:limit]
    return Page(
        total=total,
        items=[_job_out(job) for job in rows],
        next_cursor=encode([rows[-1].created_at.isoformat(), str(rows[-1].id)]) if more else None,
    )


@router.post("/v1/sources/{source_id}/runs", status_code=202)
async def start_run(source_id: uuid.UUID, principal: SourcesWrite, session: Session) -> JobOut:
    """Collect now (Connect) or run the scanner now (Managed: one run per target).

    If work is already queued or running, returns that job instead of adding more.
    """
    source = await _get(session, source_id)
    _not_demo(source)
    if source.mode == IngestMode.IMPORT.value:
        raise HTTPException(409, "This source receives imports. Upload a results file instead.")
    if source.mode == IngestMode.MANAGED.value:
        pending_run = await session.scalar(
            select(Job)
            .where(
                Job.source_id == source.id,
                Job.kind == "run",
                Job.status.in_(("queued", "running")),
            )
            .order_by(Job.created_at)
        )
        if pending_run is not None:
            return _job_out(pending_run)
        queued = await jobs.queue_runs(session, source)
        if not queued:
            raise HTTPException(422, "This source has no target to scan. Add one in its settings.")
        await session.commit()
        return _job_out(queued[0])
    pending = await session.scalar(
        select(Job).where(
            Job.source_id == source.id, Job.kind == "collect", Job.status.in_(("queued", "running"))
        )
    )
    job = pending or await jobs.enqueue(session, source.id, "collect")
    await session.commit()
    return _job_out(job)


def _import_out(imported: Import) -> ImportOut:
    return ImportOut.model_validate(imported, from_attributes=True)


async def store_upload(
    session: Session, source_id: uuid.UUID, file: UploadFile, limit: int
) -> Import:
    """Store an uploaded results file in chunks (ADR 0011). The caller queues and commits."""
    digest = hashlib.sha256()

    async def chunks() -> AsyncIterator[bytes]:
        size = 0
        while part := await file.read(CHUNK_BYTES):
            size += len(part)
            if size > limit:
                raise HTTPException(413, too_large(limit))
            digest.update(part)
            yield part

    imported = Import(
        source_id=source_id,
        filename=(file.filename or "upload")[:255],
        sha256="",
        size_bytes=0,
    )
    session.add(imported)
    await session.flush()
    size = await PostgresStore().write(session, imported.id, chunks())
    if size == 0:
        raise HTTPException(422, "The file is empty.")
    imported.size_bytes = size
    imported.sha256 = digest.hexdigest()
    return imported


def too_large(limit: int) -> str:
    size = f"{limit // (1024 * 1024)} MiB" if limit >= 1024 * 1024 else f"{limit} bytes"
    return f"The file is larger than {size}, the most Lykoi accepts (LYKOI_IMPORT_MAX_BYTES)."


def max_import_bytes(request: Request) -> int:
    settings = request.app.state.settings
    return int(settings.import_max_bytes) if settings else DEFAULT_MAX_BYTES


@router.post(
    "/v1/sources/{source_id}/imports",
    status_code=202,
    responses={413: {"description": "The file is larger than LYKOI_IMPORT_MAX_BYTES."}},
)
async def create_import(
    source_id: uuid.UUID,
    file: ResultsFile,
    principal: SourcesWrite,
    session: Session,
    request: Request,
) -> ImportOut:
    """Upload a results file to an Import source, as the tool wrote it or gzipped.

    Answers at once; the worker parses it in the background (ADR 0011). Follow it
    with ``GET /v1/imports/{import_id}``.
    """
    source = await _get(session, source_id)
    _not_demo(source)
    if source.mode != IngestMode.IMPORT.value:
        raise HTTPException(
            409, "This source does not receive imports. Only Import sources accept files."
        )
    imported = await store_upload(session, source.id, file, max_import_bytes(request))
    job = await jobs.enqueue(session, source.id, "import", {"import_id": str(imported.id)})
    imported.job_id = job.id
    await session.commit()
    await session.refresh(imported)
    return _import_out(imported)


@router.get("/v1/imports/{import_id}")
async def get_import(import_id: uuid.UUID, principal: SourcesRead, session: Session) -> ImportOut:
    """An uploaded file and what became of it: waiting, being parsed, done or failed (and why)."""
    imported = await session.get(Import, import_id)
    if imported is None:
        raise HTTPException(404, "There is no import with that ID.")
    return _import_out(imported)
