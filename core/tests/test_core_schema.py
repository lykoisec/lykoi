# SPDX-License-Identifier: AGPL-3.0-or-later
"""The initial migration against a real PostgreSQL."""

import uuid
from datetime import UTC, datetime

import pytest
from alembic.autogenerate import compare_metadata
from alembic.runtime.migration import MigrationContext
from sqlalchemy import Engine, create_engine, insert, text
from sqlalchemy.exc import IntegrityError

from lykoi.core.db.migrate import downgrade, upgrade
from lykoi.core.db.models import ApiToken, Base, Entity, EntityIdentifier, Finding, Source

NOW = datetime(2026, 11, 19, 12, 0, tzinfo=UTC)


def _entity(conn: object, kind: str = "host") -> uuid.UUID:
    entity_id = uuid.uuid4()
    conn.execute(  # type: ignore[attr-defined]
        insert(Entity).values(id=entity_id, kind=kind, first_seen=NOW, last_seen=NOW)
    )
    return entity_id


def _identifier(conn: object, entity_id: uuid.UUID, scheme: str, value: str, strength: str) -> None:
    conn.execute(  # type: ignore[attr-defined]
        insert(EntityIdentifier).values(
            entity_id=entity_id,
            scheme=scheme,
            value=value,
            strength=strength,
            first_seen=NOW,
            last_seen=NOW,
        )
    )


def test_models_match_the_migration(engine: Engine) -> None:
    with engine.connect() as conn:
        diff = compare_metadata(MigrationContext.configure(conn), Base.metadata)

    assert diff == []


def test_migration_downgrades_and_upgrades_cleanly(empty_database_url: str) -> None:
    upgrade(empty_database_url)
    downgrade(empty_database_url, "base")
    eng = create_engine(empty_database_url)
    with eng.connect() as conn:
        tables = conn.execute(
            text(
                "SELECT count(*) FROM pg_tables "
                "WHERE schemaname = 'public' AND tablename <> 'alembic_version'"
            )
        ).scalar_one()
    eng.dispose()
    upgrade(empty_database_url)

    assert tables == 0


def test_a_strong_identifier_names_one_entity(engine: Engine) -> None:
    with engine.connect() as conn:
        first, second = _entity(conn), _entity(conn)
        _identifier(conn, first, "aws_instance_id", "i-0abc", "strong")

        with pytest.raises(IntegrityError), conn.begin_nested():
            _identifier(conn, second, "aws_instance_id", "i-0abc", "strong")
        conn.rollback()


def test_weak_identifiers_can_be_shared(engine: Engine) -> None:
    with engine.connect() as conn:
        first, second = _entity(conn), _entity(conn)
        _identifier(conn, first, "hostname", "web-01", "weak")
        _identifier(conn, second, "hostname", "web-01", "weak")
        conn.rollback()


def test_entity_kind_is_checked(engine: Engine) -> None:
    with engine.connect() as conn, pytest.raises(IntegrityError):
        _entity(conn, kind="printer")


def test_findings_need_a_partition_for_their_month(engine: Engine) -> None:
    with engine.connect() as conn:
        source_id = uuid.uuid4()
        conn.execute(
            insert(Source).values(id=source_id, connector="wazuh", name="wazuh", mode="connect")
        )
        finding = {
            "time": NOW,
            "last_seen": NOW,
            "source_id": source_id,
            "dedup_key": "alert-1",
            "class_uid": 2004,
            "category_uid": 2,
            "severity_id": 4,
            "title": "Successful login after failures",
            "problem_key": "wazuh:rule:40112",
            "problem_title": "Successful login after failures",
            "ocsf": {},
        }

        with pytest.raises(Exception, match="no partition"), conn.begin_nested():
            conn.execute(insert(Finding).values(**finding))

        partition = conn.execute(
            text("SELECT lykoi_ensure_findings_partition(:ts)"), {"ts": NOW}
        ).scalar_one()
        again = conn.execute(
            text("SELECT lykoi_ensure_findings_partition(:ts)"), {"ts": NOW}
        ).scalar_one()
        conn.execute(insert(Finding).values(**finding))

        assert partition == again == "findings_2026_11"
        conn.rollback()


def test_runner_tokens_belong_to_a_connector(engine: Engine) -> None:
    with engine.connect() as conn, pytest.raises(IntegrityError):
        conn.execute(
            insert(ApiToken).values(
                name="prowler runner",
                kind="runner",
                token_hash=b"\x00" * 32,
                prefix="lykoi_ab",
                scopes=["runner"],
            )
        )


def test_the_context_graph_migration_puts_private_addresses_in_their_network(
    empty_database_url: str,
) -> None:
    """ADR 0015: stored addresses and endpoints move to the new identity rules."""
    upgrade(empty_database_url)
    downgrade(empty_database_url, "base")  # whatever an earlier test left
    upgrade(empty_database_url, "0011")
    eng = create_engine(empty_database_url)
    source_id = uuid.uuid4()
    with eng.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO sources (id, connector, name, mode, config) VALUES "
                "(:id, 'wazuh', 'lab', 'connect', CAST(:config AS jsonb))"
            ),
            {"id": source_id, "config": '{"instance": "wazuh-lab"}'},
        )
        private, public, service = (
            _entity(conn, "ip"),
            _entity(conn, "ip"),
            _entity(conn, "service"),
        )
        for entity_id, scheme, value, strength in [
            (private, "ip", "192.168.1.10", "strong"),
            (public, "ip", "203.0.113.7", "strong"),
            (service, "service_endpoint", "Web-01:22/tcp6", "weak"),
        ]:
            conn.execute(
                insert(EntityIdentifier).values(
                    entity_id=entity_id,
                    scheme=scheme,
                    value=value,
                    strength=strength,
                    source_id=source_id,
                    first_seen=NOW,
                    last_seen=NOW,
                )
            )
    upgrade(empty_database_url)
    with eng.connect() as conn:
        rows = conn.execute(
            text("SELECT entity_id, scheme, value, strength FROM entity_identifiers")
        ).all()
        scope = conn.scalar(
            text("SELECT attributes->>'scope' FROM entities WHERE id = :id"), {"id": private}
        )
    eng.dispose()

    assert {(r.entity_id, r.scheme, r.value, r.strength) for r in rows} == {
        (private, "scoped_ip", "wazuh:wazuh-lab|192.168.1.10", "strong"),
        (public, "ip", "203.0.113.7", "strong"),
        (service, "endpoint", "web-01:22/tcp", "weak"),
    }
    assert scope == "wazuh:wazuh-lab"
