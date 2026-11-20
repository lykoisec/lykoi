# SPDX-License-Identifier: AGPL-3.0-or-later
"""Bearer tokens, portal sessions and scopes (ADR 0005, ADR 0008).

Tokens are ``lykoi_`` plus 32 random bytes in base64url. Only the SHA-256
hash is stored: tokens are high-entropy, so a slow hash adds nothing.
"""

import base64
import hashlib
import hmac
import secrets
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from typing import Annotated

from fastapi import Depends, HTTPException, Request
from fastapi.security import APIKeyCookie, HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from lykoi.api.db import Session
from lykoi.api.settings import Settings
from lykoi.core.db.models import ApiSession, ApiToken

PREFIX = "lykoi_"
SESSION_COOKIE = "lykoi_session"
CSRF_HEADER = "Lykoi-CSRF"
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})


class Scope(StrEnum):
    ENTITIES_READ = "entities:read"
    FINDINGS_READ = "findings:read"
    INCIDENTS_READ = "incidents:read"
    INCIDENTS_WRITE = "incidents:write"
    POSTURE_READ = "posture:read"
    SOURCES_READ = "sources:read"
    SOURCES_WRITE = "sources:write"
    TOKENS_ADMIN = "tokens:admin"
    AUDIT_READ = "audit:read"
    RUNNER = "runner"


@dataclass(frozen=True)
class Principal:
    """Who is calling: the token, its kind, scopes and (for runners) source.

    ``session_id`` is set when the call came with a portal session cookie.
    """

    token_id: uuid.UUID
    kind: str
    scopes: frozenset[str]
    source_id: uuid.UUID | None
    name: str = ""
    expires_at: datetime | None = None
    session_id: uuid.UUID | None = None
    session_ends_at: datetime | None = None


@dataclass(frozen=True)
class NewToken:
    plain: str
    """Shown once to the person creating it, never stored."""
    digest: bytes
    prefix: str


def hash_token(plain: str) -> bytes:
    return hashlib.sha256(plain.encode()).digest()


def generate_token() -> NewToken:
    plain = PREFIX + base64.urlsafe_b64encode(secrets.token_bytes(32)).rstrip(b"=").decode()
    return NewToken(plain=plain, digest=hash_token(plain), prefix=plain[: len(PREFIX) + 4])


_bearer = HTTPBearer(auto_error=False, description="A Lykoi API token: `lykoi_…`")
_cookie = APIKeyCookie(
    name=SESSION_COOKIE,
    auto_error=False,
    scheme_name="LykoiSession",
    description=(
        "A portal session from `POST /v1/sessions` (ADR 0008). Writes also need the "
        f"`{CSRF_HEADER}: 1` header."
    ),
)

_UNAUTHORIZED = HTTPException(401, "A valid API token is required.", {"WWW-Authenticate": "Bearer"})


def _usable(token: ApiToken | None, now: datetime) -> bool:
    return (
        token is not None
        and token.revoked_at is None
        and (token.expires_at is None or token.expires_at > now)
    )


def session_ends_at(api_session: ApiSession, settings: Settings) -> datetime:
    """When the session ends if it is not used again (ADR 0008)."""
    idle_end = api_session.last_used_at + timedelta(minutes=settings.session_idle_minutes)
    return min(api_session.expires_at, idle_end)


async def token_from_bearer(session: AsyncSession, plain: str, now: datetime) -> ApiToken:
    if not plain.startswith(PREFIX):
        raise _UNAUTHORIZED
    digest = hash_token(plain)
    token = await session.scalar(select(ApiToken).where(ApiToken.token_hash == digest))
    if token is None or not hmac.compare_digest(token.token_hash, digest):
        raise _UNAUTHORIZED
    if not _usable(token, now):
        raise _UNAUTHORIZED
    return token


async def _from_cookie(
    session: AsyncSession, value: str, settings: Settings, now: datetime
) -> tuple[ApiToken, ApiSession]:
    digest = hash_token(value)
    row = (
        await session.execute(
            select(ApiSession, ApiToken)
            .join(ApiToken, ApiToken.id == ApiSession.token_id)
            .where(ApiSession.secret_hash == digest)
        )
    ).one_or_none()
    if row is None:
        raise _UNAUTHORIZED
    api_session, token = row
    if (
        not hmac.compare_digest(api_session.secret_hash, digest)
        or api_session.revoked_at is not None
        or session_ends_at(api_session, settings) <= now
        or token.kind != "user"
        or not _usable(token, now)
    ):
        raise _UNAUTHORIZED
    return token, api_session


def settings_of(request: Request) -> Settings:
    settings: Settings | None = request.app.state.settings
    if settings is None:  # pragma: no cover - the database dependency answers 503 first
        raise HTTPException(503, "The API has no database configured.")
    return settings


def principal_for(
    token: ApiToken, api_session: ApiSession | None = None, settings: Settings | None = None
) -> Principal:
    return Principal(
        token_id=token.id,
        kind=token.kind,
        scopes=frozenset(token.scopes),
        source_id=token.source_id,
        name=token.name,
        expires_at=token.expires_at,
        session_id=api_session.id if api_session else None,
        session_ends_at=(
            session_ends_at(api_session, settings) if api_session and settings else None
        ),
    )


async def authenticate(
    request: Request,
    session: Session,
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer)],
    cookie: Annotated[str | None, Depends(_cookie)],
) -> Principal:
    """The caller, from a bearer token or, failing that, a portal session cookie.

    A request with a bearer token is judged by that token alone, even if it
    also carries a cookie.
    """
    now = datetime.now(UTC)
    api_session: ApiSession | None = None
    settings: Settings | None = None
    if credentials is not None:
        token = await token_from_bearer(session, credentials.credentials, now)
    elif cookie:
        settings = settings_of(request)
        token, api_session = await _from_cookie(session, cookie, settings, now)
        if request.method not in SAFE_METHODS and request.headers.get(CSRF_HEADER) != "1":
            raise HTTPException(
                403, f"Requests signed in with a session must send the {CSRF_HEADER}: 1 header."
            )
        await session.execute(
            update(ApiSession).where(ApiSession.id == api_session.id).values(last_used_at=now)
        )
        api_session.last_used_at = now
    else:
        raise _UNAUTHORIZED
    await session.execute(update(ApiToken).where(ApiToken.id == token.id).values(last_used_at=now))
    await session.commit()
    principal = principal_for(token, api_session, settings)
    request.state.principal = principal  # read by the audit middleware
    return principal


def require(scope: Scope) -> Callable[..., Awaitable[Principal]]:
    """Dependency factory: an authenticated caller whose token has ``scope``.

    Use as ``Annotated[Principal, Depends(require(Scope.ENTITIES_READ))]``.
    """

    async def _check(principal: Annotated[Principal, Depends(authenticate)]) -> Principal:
        if scope not in principal.scopes:
            raise HTTPException(403, f"This token lacks the {scope.value} scope.")
        return principal

    return _check
