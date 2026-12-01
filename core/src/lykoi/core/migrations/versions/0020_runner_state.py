# SPDX-License-Identifier: AGPL-3.0-or-later
"""What a runner's own check said: whether its tool can work where it runs.

Revision ID: 0020
Revises: 0019
Create Date: 2026-12-01 10:00:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0020"
down_revision: str | None = "0019"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("api_tokens", sa.Column("runner_problem", sa.Text(), nullable=True))
    op.add_column(
        "api_tokens", sa.Column("runner_checked_at", sa.DateTime(timezone=True), nullable=True)
    )


def downgrade() -> None:
    op.drop_column("api_tokens", "runner_checked_at")
    op.drop_column("api_tokens", "runner_problem")
