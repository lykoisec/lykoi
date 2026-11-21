# SPDX-License-Identifier: AGPL-3.0-or-later
"""The caller's own token."""

from typing import Annotated

from fastapi import APIRouter, Depends

from lykoi.api.schemas import Me
from lykoi.api.security import Principal, authenticate

router = APIRouter(tags=["tokens"])


def me_of(principal: Principal) -> Me:
    return Me(
        token_id=principal.token_id,
        name=principal.name,
        kind="runner" if principal.kind == "runner" else "user",
        scopes=sorted(principal.scopes),
        connector=principal.connector,
        expires_at=principal.expires_at,
        session_ends_at=principal.session_ends_at,
    )


@router.get("/v1/me")
async def me(principal: Annotated[Principal, Depends(authenticate)]) -> Me:
    """Describe the caller's token: name, kind, scopes, expiry and, with a session, when it ends."""
    return me_of(principal)
