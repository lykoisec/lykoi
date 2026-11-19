# SPDX-License-Identifier: AGPL-3.0-or-later
"""The caller's own token."""

import uuid
from typing import Annotated

from fastapi import APIRouter, Depends
from pydantic import BaseModel

from lykoi.api.security import Principal, authenticate

router = APIRouter(tags=["tokens"])


class Me(BaseModel):
    token_id: uuid.UUID
    kind: str
    scopes: list[str]
    source_id: uuid.UUID | None


@router.get("/v1/me")
async def me(principal: Annotated[Principal, Depends(authenticate)]) -> Me:
    """Describe the token making the request: its kind, scopes and, for runners, its source."""
    return Me(
        token_id=principal.token_id,
        kind=principal.kind,
        scopes=sorted(principal.scopes),
        source_id=principal.source_id,
    )
