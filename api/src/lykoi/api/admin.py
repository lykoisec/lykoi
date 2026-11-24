# SPDX-License-Identifier: AGPL-3.0-or-later
"""Server-side token administration (ADR 0005).

    python -m lykoi.api.admin create-token NAME [SCOPE ...]   # default: every user scope
    python -m lykoi.api.admin create-token NAME --mcp         # read-only, for the MCP server
    python -m lykoi.api.admin revoke-token TOKEN_ID
    python -m lykoi.api.admin create-runner-token CONNECTOR --output FILE
    python -m lykoi.api.admin rotate-runner-token CONNECTOR --output FILE
    python -m lykoi.api.admin ensure-runner-token CONNECTOR --output FILE

Run it on the server, with LYKOI_DATABASE_URL set. This is how the first
admin token is created: there is no unauthenticated endpoint for it.

Runner tokens (ADR 0006) are written to FILE, readable only by its owner,
and never printed. The deployment mounts that file into the runner's
container. Rotating writes a new token, then revokes the old ones. Ensuring
keeps the token in FILE if it is still valid, and rotates otherwise: the
deployment runs it on every start (ADR 0013).
"""

import os
import re
import sys
import uuid
from datetime import UTC, datetime
from pathlib import Path

from sqlalchemy import create_engine, or_, select, update
from sqlalchemy.orm import Session

from lykoi.api.security import Scope, generate_token, hash_token
from lykoi.api.settings import get_settings
from lykoi.core.db.models import ApiToken

USER_SCOPES = [s.value for s in Scope if s is not Scope.RUNNER]
# What an AI agent needs through the MCP server, which refuses anything more (ADR 0018).
MCP_SCOPES = [
    Scope.ENTITIES_READ.value,
    Scope.FINDINGS_READ.value,
    Scope.INCIDENTS_READ.value,
    Scope.POSTURE_READ.value,
    Scope.SOURCES_READ.value,
]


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


CONNECTOR_NAME = re.compile(r"^[a-z][a-z0-9_-]{1,31}$")


def create_runner_token(url: str, connector: str) -> tuple[uuid.UUID, str]:
    """A token with only the runner scope, for every source of ``connector``."""
    if not CONNECTOR_NAME.match(connector):
        raise ValueError(f"not a connector name: {connector!r}")
    token = generate_token()
    row = ApiToken(
        name=f"{connector} runner",
        kind="runner",
        token_hash=token.digest,
        prefix=token.prefix,
        scopes=[Scope.RUNNER.value],
        connector=connector,
    )
    engine = create_engine(url)
    with Session(engine) as session:
        session.add(row)
        session.commit()
        token_id = row.id
    engine.dispose()
    return token_id, token.plain


def revoke_runner_tokens(url: str, connector: str, *, keep: uuid.UUID) -> int:
    """Revoke every active runner token of ``connector`` except ``keep``."""
    engine = create_engine(url)
    with Session(engine) as session:
        result = session.execute(
            update(ApiToken)
            .where(
                ApiToken.kind == "runner",
                ApiToken.connector == connector,
                ApiToken.id != keep,
                ApiToken.revoked_at.is_(None),
            )
            .values(revoked_at=datetime.now(UTC))
        )
        session.commit()
    engine.dispose()
    return int(result.rowcount)  # type: ignore[attr-defined]


def runner_token_is_valid(url: str, connector: str, plain: str) -> bool:
    """Whether ``plain`` is an active runner token of ``connector``."""
    now = datetime.now(UTC)
    engine = create_engine(url)
    with Session(engine) as session:
        found = session.scalar(
            select(ApiToken.id).where(
                ApiToken.token_hash == hash_token(plain),
                ApiToken.kind == "runner",
                ApiToken.connector == connector,
                ApiToken.revoked_at.is_(None),
                or_(ApiToken.expires_at.is_(None), ApiToken.expires_at > now),
            )
        )
    engine.dispose()
    return found is not None


def write_secret(path: Path, value: str) -> None:
    """Write ``value`` to ``path`` with owner-only permissions, replacing it atomically."""
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.tmp")
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "w") as handle:
        handle.write(value + "\n")
    os.replace(temporary, path)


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
        case ["create-token", name, "--mcp"]:
            token_id, plain = create_token(url, name, MCP_SCOPES)
            print(
                f"Read-only token {token_id} for the MCP server created. Copy it now: "
                "it is not stored and will not be shown again."
            )
            print(plain)
        case ["create-token", name, *scopes]:
            token_id, plain = create_token(url, name, scopes or USER_SCOPES)
            print(
                f"Token {token_id} created. Copy it now: "
                "it is not stored and will not be shown again."
            )
            print(plain)
        case ["create-runner-token", connector, "--output", output]:
            token_id, plain = create_runner_token(url, connector)
            write_secret(Path(output), plain)
            print(f"Runner token {token_id} for {connector} written to {output}.")
        case ["rotate-runner-token", connector, "--output", output]:
            token_id, plain = create_runner_token(url, connector)
            write_secret(Path(output), plain)
            revoked = revoke_runner_tokens(url, connector, keep=token_id)
            print(
                f"Runner token {token_id} for {connector} written to {output}; "
                f"{revoked} older token(s) revoked. Restart the runner to use it."
            )
        case ["ensure-runner-token", connector, "--output", output]:
            path = Path(output)
            current = path.read_text().strip() if path.is_file() else ""
            if current and runner_token_is_valid(url, connector, current):
                print(f"The runner token for {connector} in {output} is valid; kept.")
                return 0
            token_id, plain = create_runner_token(url, connector)
            write_secret(path, plain)
            revoked = revoke_runner_tokens(url, connector, keep=token_id)
            print(
                f"Runner token {token_id} for {connector} written to {output}; "
                f"{revoked} older token(s) revoked."
            )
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
