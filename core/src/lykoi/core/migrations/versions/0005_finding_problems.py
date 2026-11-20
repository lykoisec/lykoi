# SPDX-License-Identifier: AGPL-3.0-or-later
"""Group findings by problem: a CVE, a check or a rule (gap G31).

Back-fills existing rows with the rules in lykoi.core.problems, written in
SQL. Detections from before this revision carry their rule in
``unmapped.rule_id`` instead of ``finding_info.analytic``.

Revision ID: 0005
Revises: 0004
Create Date: 2026-11-20 20:10:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0005"
down_revision: str | None = "0004"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

BACKFILL = """
WITH parts AS (
    SELECT
        f.id,
        f.time,
        f.title,
        coalesce((SELECT s.connector FROM sources s WHERE s.id = f.source_id), 'unknown') AS conn,
        nullif(upper(f.ocsf #>> '{vulnerabilities,0,cve,uid}'), '') AS cve,
        nullif(f.ocsf #>> '{compliance,checks,0,uid}', '') AS check_uid,
        nullif(f.ocsf #>> '{compliance,checks,0,standards,0}', '') AS standard,
        nullif(coalesce(f.ocsf #>> '{finding_info,analytic,uid}',
                        f.ocsf #>> '{unmapped,rule_id}'), '') AS rule_uid,
        nullif(f.ocsf #>> '{finding_info,analytic,name}', '') AS rule_name,
        f.dedup_key
    FROM findings f
)
UPDATE findings f SET
    problem_key = left(CASE
        WHEN p.cve IS NOT NULL THEN 'cve:' || p.cve
        WHEN p.check_uid IS NOT NULL AND p.standard IS NOT NULL
            THEN p.conn || ':check:' || p.standard || ':' || p.check_uid
        WHEN p.check_uid IS NOT NULL THEN p.conn || ':check:' || p.check_uid
        WHEN p.rule_uid IS NOT NULL THEN p.conn || ':rule:' || p.rule_uid
        ELSE p.conn || ':finding:' || p.dedup_key
    END, 500),
    problem_title = left(coalesce(p.cve, p.rule_name, p.title), 1000)
FROM parts p
WHERE f.id = p.id AND f.time = p.time
"""


def upgrade() -> None:
    op.add_column("findings", sa.Column("problem_key", sa.Text(), nullable=True))
    op.add_column("findings", sa.Column("problem_title", sa.Text(), nullable=True))
    op.execute(BACKFILL)
    op.alter_column("findings", "problem_key", nullable=False)
    op.alter_column("findings", "problem_title", nullable=False)
    op.create_index(op.f("ix_findings_problem_key"), "findings", ["problem_key"], unique=False)


def downgrade() -> None:
    op.drop_index(op.f("ix_findings_problem_key"), table_name="findings")
    op.drop_column("findings", "problem_title")
    op.drop_column("findings", "problem_key")
