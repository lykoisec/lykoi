# SPDX-License-Identifier: AGPL-3.0-or-later
"""API tokens (ADR 0005)."""

import uuid
from datetime import UTC, datetime

from fastapi import APIRouter, HTTPException, Response
from sqlalchemy import and_, or_, select, update

from lykoi.api.db import Session
from lykoi.api.pagination import count_of, decode, encode
from lykoi.api.routes.common import Count, Cursor, Limit, TokensAdmin
from lykoi.api.schemas import Page, TokenCreate, TokenCreated, TokenOut
from lykoi.api.security import Scope, generate_token
from lykoi.core.db.models import ApiToken, Source

router = APIRouter(tags=["tokens"])

USER_SCOPES = {s.value for s in Scope if s is not Scope.RUNNER}


def _out(token: ApiToken) -> TokenOut:
    return TokenOut.model_validate(token, from_attributes=True)


@router.get("/v1/tokens")
async def list_tokens(
    principal: TokensAdmin,
    session: Session,
    count: Count = False,
    limit: Limit = 50,
    cursor: Cursor = None,
) -> Page[TokenOut]:
    """Tokens, newest first. The tokens themselves are never shown again: only their prefix."""
    query = select(ApiToken)
    total = await count_of(session, query) if count else None
    after = decode(cursor, 2)
    if after:
        created, last_id = datetime.fromisoformat(after[0]), uuid.UUID(after[1])
        query = query.where(
            or_(
                ApiToken.created_at < created,
                and_(ApiToken.created_at == created, ApiToken.id < last_id),
            )
        )
    rows = list(
        (
            await session.scalars(
                query.order_by(ApiToken.created_at.desc(), ApiToken.id.desc()).limit(limit + 1)
            )
        ).all()
    )
    more = len(rows) > limit
    rows = rows[:limit]
    return Page(
        total=total,
        items=[_out(t) for t in rows],
        next_cursor=encode([rows[-1].created_at.isoformat(), str(rows[-1].id)]) if more else None,
    )


@router.post("/v1/tokens", status_code=201)
async def create_api_token(
    body: TokenCreate, principal: TokensAdmin, session: Session
) -> TokenCreated:
    """Create a token. The response is the only time the token itself is shown."""
    scopes = sorted(set(body.scopes))
    if body.kind == "runner":
        if body.source_id is None or scopes != [Scope.RUNNER.value]:
            raise HTTPException(
                422, "A runner token needs a source_id and exactly the runner scope."
            )
        if await session.get(Source, body.source_id) is None:
            raise HTTPException(422, "There is no source with that ID.")
    else:
        if body.source_id is not None:
            raise HTTPException(422, "Only runner tokens belong to a source.")
        unknown = sorted(set(scopes) - USER_SCOPES)
        if unknown:
            raise HTTPException(422, f"Unknown or non-user scopes: {', '.join(unknown)}.")
    if body.expires_at is not None and body.expires_at <= datetime.now(UTC):
        raise HTTPException(422, "The expiry must be in the future.")

    new = generate_token()
    token = ApiToken(
        name=body.name,
        kind=body.kind,
        token_hash=new.digest,
        prefix=new.prefix,
        scopes=scopes,
        source_id=body.source_id,
        expires_at=body.expires_at,
    )
    session.add(token)
    await session.commit()
    await session.refresh(token)
    return TokenCreated(**_out(token).model_dump(), token=new.plain)


@router.delete("/v1/tokens/{token_id}", status_code=204, response_class=Response)
async def revoke_api_token(token_id: uuid.UUID, principal: TokensAdmin, session: Session) -> None:
    """Revoke a token. It stops working immediately."""
    result = await session.execute(
        update(ApiToken)
        .where(ApiToken.id == token_id, ApiToken.revoked_at.is_(None))
        .values(revoked_at=datetime.now(UTC))
    )
    await session.commit()
    if not result.rowcount:  # type: ignore[attr-defined]
        raise HTTPException(404, "There is no active token with that ID.")
