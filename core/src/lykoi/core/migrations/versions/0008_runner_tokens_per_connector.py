# SPDX-License-Identifier: AGPL-3.0-or-later
"""Bind runner tokens to a connector instead of a source (ADR 0006).

Existing runner tokens take the connector of their source.

Revision ID: 0008
Revises: 0007
Create Date: 2026-11-21 10:00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0008"
down_revision: str | None = "0007"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("api_tokens", sa.Column("connector", sa.Text(), nullable=True))
    op.execute(
        "UPDATE api_tokens t SET connector = s.connector FROM sources s WHERE s.id = t.source_id"
    )
    # A runner token whose source is gone has nothing to serve.
    op.execute(
        "UPDATE api_tokens SET revoked_at = coalesce(revoked_at, now()), connector = 'unknown' "
        "WHERE kind = 'runner' AND connector IS NULL"
    )
    op.drop_constraint(op.f("ck_api_tokens_runner_has_source"), "api_tokens", type_="check")
    op.drop_constraint(op.f("fk_api_tokens_source_id_sources"), "api_tokens", type_="foreignkey")
    op.drop_column("api_tokens", "source_id")
    op.create_check_constraint(
        op.f("ck_api_tokens_runner_has_connector"),
        "api_tokens",
        "(kind = 'runner') = (connector IS NOT NULL)",
    )


def downgrade() -> None:
    # Runner tokens cannot be tied back to one source: they are revoked and dropped.
    op.execute("DELETE FROM api_tokens WHERE kind = 'runner'")
    op.drop_constraint(op.f("ck_api_tokens_runner_has_connector"), "api_tokens", type_="check")
    op.add_column("api_tokens", sa.Column("source_id", sa.UUID(), nullable=True))
    op.create_foreign_key(
        op.f("fk_api_tokens_source_id_sources"),
        "api_tokens",
        "sources",
        ["source_id"],
        ["id"],
        ondelete="CASCADE",
    )
    op.create_check_constraint(
        op.f("ck_api_tokens_runner_has_source"),
        "api_tokens",
        "(kind = 'runner') = (source_id IS NOT NULL)",
    )
    op.drop_column("api_tokens", "connector")
