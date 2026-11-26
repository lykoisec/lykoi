# SPDX-License-Identifier: AGPL-3.0-or-later
"""Schedules at a time of day, not only every N minutes (ADR 0021).

Revision ID: 0017
Revises: 0016
Create Date: 2026-11-26 17:00:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0017"
down_revision: str | None = "0016"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "sources",
        sa.Column(
            "schedule",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("""'{"kind": "every", "minutes": 15}'::jsonb"""),
            nullable=False,
        ),
    )
    op.add_column(
        "sources", sa.Column("last_scheduled_at", sa.DateTime(timezone=True), nullable=True)
    )
    op.execute(
        "UPDATE sources SET schedule = "
        "jsonb_build_object('kind', 'every', 'minutes', schedule_minutes)"
    )
    op.drop_column("sources", "schedule_minutes")


def downgrade() -> None:
    op.add_column(
        "sources", sa.Column("schedule_minutes", sa.Integer(), server_default="15", nullable=False)
    )
    # A time of day has no interval: it becomes daily.
    op.execute(
        "UPDATE sources SET schedule_minutes = CASE WHEN schedule->>'kind' = 'every' "
        "THEN (schedule->>'minutes')::int ELSE 1440 END"
    )
    op.drop_column("sources", "last_scheduled_at")
    op.drop_column("sources", "schedule")
