# SPDX-License-Identifier: AGPL-3.0-or-later
"""Connectors, sources, runs and imports (ADR 0003)."""

import uuid
from typing import Annotated

from fastapi import APIRouter, File, Response, UploadFile

from lykoi.api.problems import not_implemented
from lykoi.api.routes.common import Cursor, Limit, SourcesRead, SourcesWrite
from lykoi.api.schemas import (
    ConnectionTest,
    ConnectorOut,
    ImportOut,
    JobOut,
    Page,
    SourceCreate,
    SourceOut,
    SourceUpdate,
)

router = APIRouter(tags=["sources"])

ResultsFile = Annotated[UploadFile, File(description="Results file from the tool, as it wrote it.")]


@router.get("/v1/connectors")
async def list_connectors(principal: SourcesRead) -> list[ConnectorOut]:
    """Connectors installed in this Lykoi, with the ingest modes each supports."""
    raise not_implemented()


@router.get("/v1/sources")
async def list_sources(
    principal: SourcesRead, limit: Limit = 50, cursor: Cursor = None
) -> Page[SourceOut]:
    """Configured sources and their status."""
    raise not_implemented()


@router.post("/v1/sources", status_code=201)
async def create_source(body: SourceCreate, principal: SourcesWrite) -> SourceOut:
    """Configure a source: connect an existing tool, accept imports, or run a managed scanner."""
    raise not_implemented()


@router.get("/v1/sources/{source_id}")
async def get_source(source_id: uuid.UUID, principal: SourcesRead) -> SourceOut:
    raise not_implemented()


@router.patch("/v1/sources/{source_id}")
async def update_source(
    source_id: uuid.UUID, body: SourceUpdate, principal: SourcesWrite
) -> SourceOut:
    raise not_implemented()


@router.delete("/v1/sources/{source_id}", status_code=204, response_class=Response)
async def delete_source(source_id: uuid.UUID, principal: SourcesWrite) -> None:
    """Remove a source. Its findings and entities stay until retention removes them."""
    raise not_implemented()


@router.post("/v1/sources/{source_id}/test")
async def test_source(source_id: uuid.UUID, principal: SourcesWrite) -> ConnectionTest:
    """Check that Lykoi can reach the source with its credentials."""
    raise not_implemented()


@router.post("/v1/sources/{source_id}/runs", status_code=202)
async def start_run(source_id: uuid.UUID, principal: SourcesWrite) -> JobOut:
    """Collect now (Connect) or run the scanner now (Managed)."""
    raise not_implemented()


@router.post("/v1/sources/{source_id}/imports", status_code=202)
async def create_import(
    source_id: uuid.UUID, file: ResultsFile, principal: SourcesWrite
) -> ImportOut:
    """Upload a results file (Import mode). Parsed in the background."""
    raise not_implemented()


@router.get("/v1/imports/{import_id}")
async def get_import(import_id: uuid.UUID, principal: SourcesRead) -> ImportOut:
    raise not_implemented()
