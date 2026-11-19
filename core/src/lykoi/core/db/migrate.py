# SPDX-License-Identifier: AGPL-3.0-or-later
"""Run the Alembic migrations that ship inside this package.

    python -m lykoi.core.db.migrate upgrade              # to the latest schema
    python -m lykoi.core.db.migrate downgrade <revision>
    python -m lykoi.core.db.migrate revision "message"   # developers: autogenerate

The database URL comes from ``LYKOI_DATABASE_URL``, for example
``postgresql+psycopg://lykoi:secret@localhost:5432/lykoi``.
"""

import os
import sys
from pathlib import Path

from alembic import command
from alembic.config import Config

from lykoi.core.db import normalise_url

MIGRATIONS = Path(__file__).resolve().parent.parent / "migrations"


def config(url: str) -> Config:
    cfg = Config()
    cfg.set_main_option("script_location", str(MIGRATIONS))
    # ConfigParser interpolation: escape any % in passwords.
    cfg.set_main_option("sqlalchemy.url", normalise_url(url).replace("%", "%%"))
    return cfg


def upgrade(url: str, revision: str = "head") -> None:
    command.upgrade(config(url), revision)


def downgrade(url: str, revision: str) -> None:
    command.downgrade(config(url), revision)


def main(argv: list[str]) -> int:
    url = os.environ.get("LYKOI_DATABASE_URL")
    if not url:
        print("Set LYKOI_DATABASE_URL to the PostgreSQL URL.", file=sys.stderr)
        return 2
    match argv:
        case ["upgrade"]:
            upgrade(url)
        case ["upgrade", revision]:
            upgrade(url, revision)
        case ["downgrade", revision]:
            downgrade(url, revision)
        case ["revision", message]:
            command.revision(config(url), message=message, autogenerate=True)
        case _:
            print(__doc__, file=sys.stderr)
            return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
