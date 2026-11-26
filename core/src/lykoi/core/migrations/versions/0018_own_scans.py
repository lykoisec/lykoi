# SPDX-License-Identifier: AGPL-3.0-or-later
"""Lykoi's own scans, told apart from attacks (ADR 0022).

Revision ID: 0018
Revises: 0017
Create Date: 2026-11-26 18:00:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0018"
down_revision: str | None = "0017"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "scan_windows",
        sa.Column("job_id", sa.UUID(), nullable=False),
        sa.Column("address", sa.Text(), nullable=False),
        sa.Column("source_id", sa.UUID(), nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["job_id"], ["jobs.id"], name=op.f("fk_scan_windows_job_id_jobs"), ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(
            ["source_id"],
            ["sources.id"],
            name=op.f("fk_scan_windows_source_id_sources"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("job_id", "address", name=op.f("pk_scan_windows")),
    )
    op.create_index(op.f("ix_scan_windows_source_id"), "scan_windows", ["source_id"], unique=False)
    op.add_column("findings", sa.Column("own_scan_job_id", sa.UUID(), nullable=True))


def downgrade() -> None:
    op.drop_column("findings", "own_scan_job_id")
    op.drop_index(op.f("ix_scan_windows_source_id"), table_name="scan_windows")
    op.drop_table("scan_windows")
