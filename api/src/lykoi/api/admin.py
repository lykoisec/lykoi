# SPDX-License-Identifier: AGPL-3.0-or-later
"""Server-side token administration (ADR 0005).

    python -m lykoi.api.admin create-token NAME [SCOPE ...]   # default: every user scope
    python -m lykoi.api.admin revoke-token TOKEN_ID

Run it on the server, with LYKOI_DATABASE_URL set. This is how the first
admin token is created: there is no unauthenticated endpoint for it.
"""

import sys
import uuid
from datetime import UTC, datetime

from sqlalchemy import create_engine, update
from sqlalchemy.orm import Session

from lykoi.api.security import Scope, generate_token
from lykoi.api.settings import get_settings
from lykoi.core.db.models import ApiToken

USER_SCOPES = [s.value for s in Scope if s is not Scope.RUNNER]


def create_token(url: str, name: str, scopes: list[str]) -> tuple[uuid.UUID, str]:
    unknown = sorted(set(scopes) - set(USER_SCOPES))
    if unknown:
        raise ValueError(f"unknown or non-user scopes: {', '.join(unknown)}")
    token = generate_token()
    row = ApiToken(
        name=name, kind="user", token_hash=token.digest, prefix=token.prefix, scopes=scopes
    )
    engine = create_engine(url)
    with Session(engine) as session:
        session.add(row)
        session.commit()
        token_id = row.id
    engine.dispose()
    return token_id, token.plain


def revoke_token(url: str, token_id: uuid.UUID) -> bool:
    engine = create_engine(url)
    with Session(engine) as session:
        result = session.execute(
            update(ApiToken)
            .where(ApiToken.id == token_id, ApiToken.revoked_at.is_(None))
            .values(revoked_at=datetime.now(UTC))
        )
        session.commit()
    engine.dispose()
    return bool(result.rowcount)  # type: ignore[attr-defined]


def main(argv: list[str]) -> int:
    url = get_settings().database_url
    match argv:
        case ["create-token", name, *scopes]:
            token_id, plain = create_token(url, name, scopes or USER_SCOPES)
            print(
                f"Token {token_id} created. Copy it now: "
                "it is not stored and will not be shown again."
            )
            print(plain)
        case ["revoke-token", token_id]:
            revoked = revoke_token(url, uuid.UUID(token_id))
            print("Token revoked." if revoked else "No active token with that ID.")
            return 0 if revoked else 1
        case _:
            print(__doc__, file=sys.stderr)
            return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
