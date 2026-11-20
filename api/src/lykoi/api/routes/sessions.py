# SPDX-License-Identifier: AGPL-3.0-or-later
"""Portal sessions (ADR 0008): exchange a user token once for an httpOnly cookie."""

import secrets
from datetime import UTC, datetime, timedelta
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from sqlalchemy import delete, update

from lykoi.api.db import Session
from lykoi.api.routes.me import me_of
from lykoi.api.schemas import Me, SessionCreate
from lykoi.api.security import (
    CSRF_HEADER,
    SESSION_COOKIE,
    Principal,
    authenticate,
    hash_token,
    principal_for,
    settings_of,
    token_from_bearer,
)
from lykoi.core.db.models import ApiSession

router = APIRouter(tags=["sessions"])


def _require_csrf_header(request: Request) -> None:
    if request.headers.get(CSRF_HEADER) != "1":
        raise HTTPException(403, f"Send the {CSRF_HEADER}: 1 header to sign in.")


@router.post(
    "/v1/sessions",
    status_code=201,
    openapi_extra={"security": []},
    responses={201: {"description": "Signed in. The session is in the `lykoi_session` cookie."}},
)
async def create_session(
    body: SessionCreate, request: Request, response: Response, session: Session
) -> Me:
    """Sign in to the portal: exchange a user token for a session cookie.

    The token is checked and forgotten: only the session is kept, as an
    httpOnly, Secure, SameSite=Strict cookie. Needs the `Lykoi-CSRF: 1` header.
    Runner tokens cannot sign in.
    """
    _require_csrf_header(request)
    settings = settings_of(request)
    now = datetime.now(UTC)
    token = await token_from_bearer(session, body.token.get_secret_value(), now)
    if token.kind != "user":
        raise HTTPException(403, "Runner tokens cannot sign in to the portal.")

    # Ended sessions are of no use: drop them while we are here.
    await session.execute(
        delete(ApiSession).where(
            (ApiSession.expires_at < now)
            | (ApiSession.last_used_at < now - timedelta(minutes=settings.session_idle_minutes))
            | ApiSession.revoked_at.is_not(None)
        )
    )
    secret = secrets.token_urlsafe(32)
    api_session = ApiSession(
        token_id=token.id,
        secret_hash=hash_token(secret),
        last_used_at=now,
        expires_at=now + timedelta(hours=settings.session_max_hours),
    )
    session.add(api_session)
    await session.commit()

    principal = principal_for(token, api_session, settings)
    request.state.principal = principal  # read by the audit middleware
    response.set_cookie(
        SESSION_COOKIE,
        secret,
        max_age=settings.session_max_hours * 3600,
        path="/v1",
        secure=settings.session_cookie_secure,
        httponly=True,
        samesite="strict",
    )
    return me_of(principal)


@router.delete("/v1/sessions/current", status_code=204)
async def delete_session(
    principal: Annotated[Principal, Depends(authenticate)],
    request: Request,
    session: Session,
) -> Response:
    """Sign out: end the current session and clear its cookie. With a bearer token, nothing ends."""
    if principal.session_id is not None:
        await session.execute(
            update(ApiSession)
            .where(ApiSession.id == principal.session_id)
            .values(revoked_at=datetime.now(UTC))
        )
        await session.commit()
    response = Response(status_code=204)
    response.delete_cookie(
        SESSION_COOKIE,
        path="/v1",
        secure=settings_of(request).session_cookie_secure,
        httponly=True,
        samesite="strict",
    )
    return response
