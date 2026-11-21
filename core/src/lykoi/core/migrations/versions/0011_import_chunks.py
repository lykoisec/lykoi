# SPDX-License-Identifier: AGPL-3.0-or-later
"""Uploaded files wait in chunks in an unlogged table (ADR 0011).

Revision ID: 0011
Revises: 0010
Create Date: 2026-11-21 20:10:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0011"
down_revision: str | None = "0010"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "import_chunks",
        sa.Column("import_id", sa.UUID(), nullable=False),
        sa.Column("seq", sa.Integer(), nullable=False),
        sa.Column("data", sa.LargeBinary(), nullable=False),
        sa.ForeignKeyConstraint(
            ["import_id"],
            ["imports.id"],
            name=op.f("fk_import_chunks_import_id_imports"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("import_id", "seq", name=op.f("pk_import_chunks")),
    )
    # Transient data: no WAL, not replicated, emptied after a crash.
    op.execute("ALTER TABLE import_chunks SET UNLOGGED")
    # Bytes are stored as uploaded (often gzip): do not try to compress them again.
    op.execute("ALTER TABLE import_chunks ALTER COLUMN data SET STORAGE EXTERNAL")


def downgrade() -> None:
    op.drop_table("import_chunks")
