# SPDX-License-Identifier: AGPL-3.0-or-later
"""Threat intelligence: indicators and CVE facts, never entities (ADR 0017).

Revision ID: 0014
Revises: 0013
Create Date: 2026-11-23 21:00:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0014"
down_revision: str | None = "0013"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "intel_indicators",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("source_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("scheme", sa.Text(), nullable=False),
        sa.Column("value", sa.Text(), nullable=False),
        sa.Column("feed", sa.Text(), nullable=False),
        sa.Column("threat", sa.Text(), nullable=False),
        sa.Column("confidence", sa.SmallInteger(), nullable=False),
        sa.Column("reference", sa.Text(), nullable=True),
        sa.Column("url", sa.Text(), nullable=True),
        sa.Column("first_seen", sa.DateTime(timezone=True), nullable=True),
        sa.Column("collected_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["source_id"],
            ["sources.id"],
            name=op.f("fk_intel_indicators_source_id_sources"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_intel_indicators")),
        sa.UniqueConstraint(
            "source_id", "scheme", "value", "feed", "threat", name="uq_intel_indicators"
        ),
    )
    op.create_index("ix_intel_indicators_scheme_value", "intel_indicators", ["scheme", "value"])
    op.create_table(
        "cve_intel",
        sa.Column("cve", sa.Text(), nullable=False),
        sa.Column("source_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("kev", sa.Boolean(), nullable=True),
        sa.Column("kev_added", sa.Date(), nullable=True),
        sa.Column("ransomware", sa.Boolean(), nullable=True),
        sa.Column("epss", sa.Float(), nullable=True),
        sa.Column("epss_percentile", sa.Float(), nullable=True),
        sa.Column("collected_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["source_id"],
            ["sources.id"],
            name=op.f("fk_cve_intel_source_id_sources"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("cve", "source_id", name=op.f("pk_cve_intel")),
    )


def downgrade() -> None:
    op.drop_table("cve_intel")
    op.drop_index("ix_intel_indicators_scheme_value", table_name="intel_indicators")
    op.drop_table("intel_indicators")
