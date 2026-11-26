# SPDX-License-Identifier: AGPL-3.0-or-later
"""A live pass between collections, for events that cannot wait (ADR 0021).

Revision ID: 0016
Revises: 0015
Create Date: 2026-11-26 16:00:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0016"
down_revision: str | None = "0015"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("sources", sa.Column("live_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column(
        "sources", sa.Column("live_success_at", sa.DateTime(timezone=True), nullable=True)
    )
    op.add_column("sources", sa.Column("live_error", sa.Text(), nullable=True))
    op.drop_constraint(op.f("ck_jobs_kind"), "jobs", type_="check")
    op.create_check_constraint(
        op.f("ck_jobs_kind"), "jobs", "kind IN ('collect', 'live', 'import', 'run')"
    )


def downgrade() -> None:
    op.execute("DELETE FROM jobs WHERE kind = 'live'")
    op.drop_constraint(op.f("ck_jobs_kind"), "jobs", type_="check")
    op.create_check_constraint(op.f("ck_jobs_kind"), "jobs", "kind IN ('collect', 'import', 'run')")
    op.drop_column("sources", "live_error")
    op.drop_column("sources", "live_success_at")
    op.drop_column("sources", "live_at")
