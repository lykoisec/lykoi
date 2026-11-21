# SPDX-License-Identifier: AGPL-3.0-or-later
"""Shared parameters and permission types for /v1 routes."""

from typing import Annotated

from fastapi import Depends, Query

from lykoi.api.security import Principal, Scope, require

Limit = Annotated[int, Query(ge=1, le=500, description="Items per page.")]
Cursor = Annotated[str | None, Query(description="`next_cursor` from the previous page.")]
Count = Annotated[bool, Query(description="Also return `total`: the items that match the filters.")]

# A principal whose token holds the named scope. Use as a parameter type.
EntitiesRead = Annotated[Principal, Depends(require(Scope.ENTITIES_READ))]
FindingsRead = Annotated[Principal, Depends(require(Scope.FINDINGS_READ))]
IncidentsRead = Annotated[Principal, Depends(require(Scope.INCIDENTS_READ))]
IncidentsWrite = Annotated[Principal, Depends(require(Scope.INCIDENTS_WRITE))]
PostureRead = Annotated[Principal, Depends(require(Scope.POSTURE_READ))]
SourcesRead = Annotated[Principal, Depends(require(Scope.SOURCES_READ))]
SourcesWrite = Annotated[Principal, Depends(require(Scope.SOURCES_WRITE))]
TokensAdmin = Annotated[Principal, Depends(require(Scope.TOKENS_ADMIN))]
AuditRead = Annotated[Principal, Depends(require(Scope.AUDIT_READ))]
Runner = Annotated[Principal, Depends(require(Scope.RUNNER))]
