# SPDX-License-Identifier: AGPL-3.0-or-later
"""The context graph: more entity kinds and relationships, identity by kind (ADR 0015).

Stored identifiers move to the new rules: private addresses become ``scoped_ip`` in
the network of the source that reported them, ``service_endpoint`` becomes
``endpoint``, and every identifier's strength is recalculated for its entity's kind.

Revision ID: 0012
Revises: 0011
Create Date: 2026-11-23 18:00:00.000000
"""

import ipaddress
from collections.abc import Sequence
from typing import Any
from urllib.parse import urlsplit

import sqlalchemy as sa
from alembic import op

revision: str = "0012"
down_revision: str | None = "0011"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

OLD_KINDS = ("host", "ip", "user", "service", "cloud_account", "cloud_resource", "container_image")
KINDS = (
    "host",
    "workload",
    "container_image",
    "service",
    "web_app",
    "domain",
    "ip",
    "network",
    "data_store",
    "user",
    "group",
    "role",
    "policy",
    "file",
    "cloud_account",
    "cloud_resource",
)
OLD_RELATIONSHIPS = (
    "has_ip",
    "runs_on",
    "runs_image",
    "belongs_to",
    "exposes",
    "logged_into",
    "connected_to",
)
RELATIONSHIPS = (
    "belongs_to",
    "has_ip",
    "exposes",
    "runs_on",
    "runs_image",
    "runs_as",
    "resolves_to",
    "routes_to",
    "served_by",
    "in_network",
    "protected_by",
    "part_of",
    "member_of",
    "has_role",
    "can_assume",
    "has_policy",
    "logged_into",
    "connected_to",
    "has_file",
)


def _in(column: str, values: Sequence[str]) -> str:
    return f"{column} IN ({', '.join(repr(v) for v in values)})"


def _constraints(
    kinds: Sequence[str], relationships: Sequence[str], reasons: Sequence[str]
) -> None:
    op.drop_constraint(op.f("ck_entities_kind"), "entities", type_="check")
    op.create_check_constraint(op.f("ck_entities_kind"), "entities", _in("kind", kinds))
    op.drop_constraint(op.f("ck_relationships_kind"), "relationships", type_="check")
    op.create_check_constraint(
        op.f("ck_relationships_kind"), "relationships", _in("kind", relationships)
    )
    op.drop_constraint(op.f("ck_entity_merges_reason"), "entity_merges", type_="check")
    op.create_check_constraint(
        op.f("ck_entity_merges_reason"), "entity_merges", _in("reason", reasons)
    )


def _scope(connector: str | None, config: dict[str, Any] | None, source_id: Any) -> str:
    """The network a stored private address was seen in: the scope its connector uses now."""
    config = config or {}
    if connector == "wazuh":
        instance = config.get("instance") or urlsplit(str(config.get("manager_url") or "")).netloc
        if instance:
            return f"wazuh:{instance}"
    return f"source:{source_id}" if source_id else "unknown"


def upgrade() -> None:
    from lykoi.connectors.sdk import EntityKind, Identifier, is_global, strength

    _constraints(KINDS, RELATIONSHIPS, ("identifier", "manual", "adoption"))
    conn = op.get_bind()
    rows = conn.execute(
        sa.text(
            "SELECT i.id, i.scheme, i.value, i.strength, e.id AS entity_id, e.kind, "
            "s.connector, s.config, i.source_id "
            "FROM entity_identifiers i JOIN entities e ON e.id = i.entity_id "
            "LEFT JOIN sources s ON s.id = i.source_id"
        )
    ).mappings()
    for row in list(rows):
        scheme, value = row["scheme"], row["value"]
        if scheme == "service_endpoint":
            scheme = "endpoint"
        if scheme == "ip":
            address = ipaddress.ip_address(value)
            if not is_global(address):
                scope = _scope(row["connector"], row["config"], row["source_id"])
                scheme, value = "scoped_ip", f"{scope}|{address}"
                conn.execute(
                    sa.text(
                        "UPDATE entities SET attributes = attributes || "
                        "jsonb_build_object('scope', CAST(:scope AS text)) WHERE id = :id"
                    ),
                    {"scope": scope, "id": row["entity_id"]},
                )
        try:
            identifier = Identifier.model_validate({"scheme": scheme, "value": value})
        except ValueError:
            identifier = Identifier.model_construct(scheme=scheme, value=value)
        new_strength = strength(EntityKind(row["kind"]), identifier).value
        if (identifier.scheme, identifier.value, new_strength) != (
            row["scheme"],
            row["value"],
            row["strength"],
        ):
            conn.execute(
                sa.text(
                    "UPDATE entity_identifiers SET scheme = :scheme, value = :value, "
                    "strength = :strength WHERE id = :id"
                ),
                {
                    "scheme": identifier.scheme,
                    "value": identifier.value,
                    "strength": new_strength,
                    "id": row["id"],
                },
            )


def downgrade() -> None:
    conn = op.get_bind()
    newer = conn.scalar(
        sa.text("SELECT count(*) FROM entities WHERE NOT (kind = ANY(:kinds))"),
        {"kinds": list(OLD_KINDS)},
    ) or conn.scalar(
        sa.text("SELECT count(*) FROM relationships WHERE NOT (kind = ANY(:kinds))"),
        {"kinds": list(OLD_RELATIONSHIPS)},
    )
    if newer:
        raise RuntimeError(
            "The database holds entity or relationship kinds from ADR 0015. "
            "Downgrading would lose them; restore a backup from before the upgrade instead."
        )
    conn.execute(
        sa.text(
            "UPDATE entity_identifiers SET scheme = 'ip', strength = 'strong', "
            "value = split_part(value, '|', 2) WHERE scheme = 'scoped_ip'"
        )
    )
    conn.execute(
        sa.text(
            "UPDATE entity_identifiers SET scheme = 'service_endpoint', strength = 'weak' "
            "WHERE scheme = 'endpoint'"
        )
    )
    conn.execute(sa.text("UPDATE entity_identifiers SET strength = 'strong' WHERE scheme = 'ip'"))
    conn.execute(
        sa.text("UPDATE entity_merges SET reason = 'identifier' WHERE reason = 'adoption'")
    )
    _constraints(OLD_KINDS, OLD_RELATIONSHIPS, ("identifier", "manual"))
