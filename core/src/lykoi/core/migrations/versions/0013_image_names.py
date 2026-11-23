# SPDX-License-Identifier: AGPL-3.0-or-later
"""Image names in Docker's canonical form (ADR 0015).

``nginx:1.27`` from a pod and ``docker.io/library/nginx:1.27`` from a scanner are
one name; stored names move to the form the SDK now writes.

Revision ID: 0013
Revises: 0012
Create Date: 2026-11-23 20:00:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0013"
down_revision: str | None = "0012"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    from lykoi.connectors.sdk import Identifier

    conn = op.get_bind()
    rows = conn.execute(
        sa.text("SELECT id, entity_id, value FROM entity_identifiers WHERE scheme = 'image_name'")
    ).all()
    for row in rows:
        try:
            value = Identifier(scheme="image_name", value=row.value).value
        except ValueError:
            continue
        if value == row.value:
            continue
        taken = conn.scalar(
            sa.text(
                "SELECT count(*) FROM entity_identifiers WHERE entity_id = :entity "
                "AND scheme = 'image_name' AND value = :value"
            ),
            {"entity": row.entity_id, "value": value},
        )
        if taken:
            conn.execute(sa.text("DELETE FROM entity_identifiers WHERE id = :id"), {"id": row.id})
        else:
            conn.execute(
                sa.text("UPDATE entity_identifiers SET value = :value WHERE id = :id"),
                {"value": value, "id": row.id},
            )


def downgrade() -> None:
    pass  # the canonical form is still a valid name for older code
