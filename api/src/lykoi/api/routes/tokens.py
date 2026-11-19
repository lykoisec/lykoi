# SPDX-License-Identifier: AGPL-3.0-or-later
"""API tokens (ADR 0005)."""

import uuid

from fastapi import APIRouter, Response

from lykoi.api.problems import not_implemented
from lykoi.api.routes.common import Cursor, Limit, TokensAdmin
from lykoi.api.schemas import Page, TokenCreate, TokenCreated, TokenOut

router = APIRouter(tags=["tokens"])


@router.get("/v1/tokens")
async def list_tokens(
    principal: TokensAdmin, limit: Limit = 50, cursor: Cursor = None
) -> Page[TokenOut]:
    raise not_implemented()


@router.post("/v1/tokens", status_code=201)
async def create_api_token(body: TokenCreate, principal: TokensAdmin) -> TokenCreated:
    """Create a token. The response is the only time the token itself is shown."""
    raise not_implemented()


@router.delete("/v1/tokens/{token_id}", status_code=204, response_class=Response)
async def revoke_api_token(token_id: uuid.UUID, principal: TokensAdmin) -> None:
    """Revoke a token. It stops working immediately."""
    raise not_implemented()
