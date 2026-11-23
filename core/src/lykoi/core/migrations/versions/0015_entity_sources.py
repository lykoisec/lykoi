# SPDX-License-Identifier: AGPL-3.0-or-later
"""Every source that reports an entity, not only the first to give each identifier.

Revision ID: 0015
Revises: 0014
Create Date: 2026-11-24 10:00:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0015"
down_revision: str | None = "0014"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "entity_sources",
        sa.Column("entity_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("source_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("first_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["entity_id"],
            ["entities.id"],
            name=op.f("fk_entity_sources_entity_id_entities"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["source_id"],
            ["sources.id"],
            name=op.f("fk_entity_sources_source_id_sources"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("entity_id", "source_id", name=op.f("pk_entity_sources")),
    )
    op.create_index(
        op.f("ix_entity_sources_source_id"), "entity_sources", ["source_id"], unique=False
    )
    # What is known so far: the sources that gave each identifier.
    op.execute(
        """
        INSERT INTO entity_sources (entity_id, source_id, first_seen, last_seen)
        SELECT entity_id, source_id, min(first_seen), max(last_seen)
        FROM entity_identifiers WHERE source_id IS NOT NULL
        GROUP BY entity_id, source_id
        """
    )


def downgrade() -> None:
    op.drop_index(op.f("ix_entity_sources_source_id"), table_name="entity_sources")
    op.drop_table("entity_sources")
