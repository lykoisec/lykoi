# SPDX-License-Identifier: AGPL-3.0-or-later
"""Demo sources: loaded by the demo, never collected.

Revision ID: 0019
Revises: 0018
Create Date: 2026-11-26 19:00:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0019"
down_revision: str | None = "0018"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "sources",
        sa.Column("demo", sa.Boolean(), server_default=sa.text("false"), nullable=False),
    )
    # Installs that loaded the demo before: its sources all point at .invalid hosts or
    # carry the demo's names.
    op.execute("UPDATE sources SET demo = true WHERE name LIKE '%(demo)'")


def downgrade() -> None:
    op.drop_column("sources", "demo")
