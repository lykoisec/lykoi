# SPDX-License-Identifier: AGPL-3.0-or-later
"""Bearer tokens and scopes (ADR 0005).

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
from datetime import UTC, datetime
from enum import StrEnum
from typing import Annotated

from fastapi import Depends, HTTPException, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select, update

from lykoi.api.db import Session
from lykoi.core.db.models import ApiToken

PREFIX = "lykoi_"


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
    """Who is calling: the token, its kind, scopes and (for runners) source."""

    token_id: uuid.UUID
    kind: str
    scopes: frozenset[str]
    source_id: uuid.UUID | None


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

_UNAUTHORIZED = HTTPException(401, "A valid API token is required.", {"WWW-Authenticate": "Bearer"})


async def authenticate(
    request: Request,
    session: Session,
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer)],
) -> Principal:
    if credentials is None or not credentials.credentials.startswith(PREFIX):
        raise _UNAUTHORIZED
    digest = hash_token(credentials.credentials)
    token = await session.scalar(select(ApiToken).where(ApiToken.token_hash == digest))
    now = datetime.now(UTC)
    if (
        token is None
        or not hmac.compare_digest(token.token_hash, digest)
        or token.revoked_at is not None
        or (token.expires_at is not None and token.expires_at <= now)
    ):
        raise _UNAUTHORIZED
    await session.execute(update(ApiToken).where(ApiToken.id == token.id).values(last_used_at=now))
    await session.commit()
    principal = Principal(
        token_id=token.id,
        kind=token.kind,
        scopes=frozenset(token.scopes),
        source_id=token.source_id,
    )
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
