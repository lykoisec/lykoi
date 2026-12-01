# SPDX-License-Identifier: AGPL-3.0-or-later
"""PostgreSQL tables for the entity model, ingest and API security (ADR 0004, 0005).

Allowed values are CHECK constraints over text rather than PostgreSQL enum
types, so adding a value is a one-line migration. The ``findings`` table is
partitioned by month in the migration; the ORM maps it like any other table.
"""

import uuid
from datetime import date, datetime
from decimal import Decimal
from typing import Any

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    Date,
    DateTime,
    Float,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    Integer,
    LargeBinary,
    MetaData,
    Numeric,
    SmallInteger,
    Text,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import ARRAY, INET, JSONB, UUID
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

from lykoi.connectors.sdk import EntityKind, IngestMode, RelationshipKind, Strength

NAMING = {
    "ix": "ix_%(column_0_label)s",
    "uq": "uq_%(table_name)s_%(column_0_name)s",
    "ck": "ck_%(table_name)s_%(constraint_name)s",
    "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
    "pk": "pk_%(table_name)s",
}

RISK_DOMAINS = ("endpoint", "cloud", "vulnerability", "identity", "network", "threat_intel")


def _one_of(column: str, values: tuple[str, ...] | list[str]) -> str:
    quoted = ", ".join(f"'{v}'" for v in values)
    return f"{column} IN ({quoted})"


def _values(enum: type[Any]) -> tuple[str, ...]:
    return tuple(member.value for member in enum)


class Base(DeclarativeBase):
    metadata = MetaData(naming_convention=NAMING)


def _uuid_pk() -> Mapped[uuid.UUID]:
    return mapped_column(
        UUID(as_uuid=True), primary_key=True, server_default=func.gen_random_uuid()
    )


def _now() -> Mapped[datetime]:
    return mapped_column(DateTime(timezone=True), server_default=func.now())


class Source(Base):
    """A configured source: one tool, in one ingest mode."""

    __tablename__ = "sources"
    __table_args__ = (
        CheckConstraint(_one_of("mode", _values(IngestMode)), name="mode"),
        CheckConstraint(_one_of("status", ("unknown", "ok", "error")), name="status"),
    )

    id: Mapped[uuid.UUID] = _uuid_pk()
    connector: Mapped[str] = mapped_column(Text)
    name: Mapped[str] = mapped_column(Text, unique=True)
    mode: Mapped[str] = mapped_column(Text)
    config: Mapped[dict[str, Any]] = mapped_column(JSONB, server_default=text("'{}'::jsonb"))
    secrets_encrypted: Mapped[str | None] = mapped_column(Text)
    """Connector credentials, encrypted with LYKOI_SECRET_KEY. Never returned by the API."""
    enabled: Mapped[bool] = mapped_column(Boolean, server_default=text("true"))
    demo: Mapped[bool] = mapped_column(Boolean, server_default=text("false"))
    """Loaded by the demo: no tool behind it, so it is never collected, scanned or polled."""
    status: Mapped[str] = mapped_column(Text, server_default="unknown")
    status_detail: Mapped[str | None] = mapped_column(Text)
    last_run_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_success_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    """Start of the last successful collection: the next one reads from here."""
    schedule: Mapped[dict[str, Any]] = mapped_column(
        JSONB, server_default=text("""'{"kind": "every", "minutes": 15}'::jsonb""")
    )
    """When it runs (ADR 0021): ``lykoi.core.schedule.Every`` or ``At``."""
    last_scheduled_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    """The last scheduled time a run was queued for, for schedules at a time of day."""
    live_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    """Start of the last live pass (ADR 0021): events only, between collections."""
    live_success_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    """Start of the last live pass that worked: the next one reads from here."""
    live_error: Mapped[str | None] = mapped_column(Text)
    """Why the last live pass failed, until one works again."""
    created_at: Mapped[datetime] = _now()
    updated_at: Mapped[datetime] = _now()


class Entity(Base):
    __tablename__ = "entities"
    __table_args__ = (
        CheckConstraint(_one_of("kind", _values(EntityKind)), name="kind"),
        CheckConstraint("merged_into IS NULL OR merged_into <> id", name="not_self_merged"),
        Index("ix_entities_kind_last_seen", "kind", "last_seen"),
    )

    id: Mapped[uuid.UUID] = _uuid_pk()
    kind: Mapped[str] = mapped_column(Text)
    display_name: Mapped[str | None] = mapped_column(Text)
    attributes: Mapped[dict[str, Any]] = mapped_column(JSONB, server_default=text("'{}'::jsonb"))
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    merged_into: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("entities.id"), index=True)
    created_at: Mapped[datetime] = _now()


class EntitySource(Base):
    """A source that reported an entity, by any identifier (ADR 0015). Rows stay on the
    entity a source named: an entity's sources include those merged into it."""

    __tablename__ = "entity_sources"

    entity_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("entities.id", ondelete="CASCADE"), primary_key=True
    )
    source_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("sources.id", ondelete="CASCADE"), primary_key=True, index=True
    )
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class EntityIdentifier(Base):
    __tablename__ = "entity_identifiers"
    __table_args__ = (
        CheckConstraint(_one_of("strength", _values(Strength)), name="strength"),
        UniqueConstraint(
            "entity_id", "scheme", "value", name="uq_entity_identifiers_entity_scheme_value"
        ),
        # A strong identifier names one entity at most (ADR 0004).
        Index(
            "uq_entity_identifiers_strong",
            "scheme",
            "value",
            unique=True,
            postgresql_where=text("strength = 'strong'"),
        ),
        Index("ix_entity_identifiers_scheme_value", "scheme", "value"),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    entity_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("entities.id", ondelete="CASCADE"))
    scheme: Mapped[str] = mapped_column(Text)
    value: Mapped[str] = mapped_column(Text)
    strength: Mapped[str] = mapped_column(Text)
    source_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("sources.id", ondelete="SET NULL")
    )
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class Relationship(Base):
    __tablename__ = "relationships"
    __table_args__ = (
        CheckConstraint(_one_of("kind", _values(RelationshipKind)), name="kind"),
        CheckConstraint("from_entity_id <> to_entity_id", name="not_self"),
        UniqueConstraint(
            "kind", "from_entity_id", "to_entity_id", name="uq_relationships_kind_from_to"
        ),
        Index("ix_relationships_to_entity_id", "to_entity_id"),
    )

    id: Mapped[uuid.UUID] = _uuid_pk()
    kind: Mapped[str] = mapped_column(Text)
    from_entity_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("entities.id", ondelete="CASCADE"))
    to_entity_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("entities.id", ondelete="CASCADE"))
    source_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("sources.id", ondelete="SET NULL")
    )
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class EntityMerge(Base):
    """Every merge, so it can be explained and undone (ADR 0004)."""

    __tablename__ = "entity_merges"
    __table_args__ = (
        CheckConstraint(_one_of("reason", ("identifier", "manual", "adoption")), name="reason"),
    )

    id: Mapped[uuid.UUID] = _uuid_pk()
    survivor_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("entities.id"))
    merged_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("entities.id"))
    reason: Mapped[str] = mapped_column(Text)
    scheme: Mapped[str | None] = mapped_column(Text)
    value: Mapped[str | None] = mapped_column(Text)
    token_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("api_tokens.id", ondelete="SET NULL")
    )
    moved: Mapped[dict[str, Any]] = mapped_column(JSONB, server_default=text("'{}'::jsonb"))
    """What moved to the survivor (identifier IDs), so the merge can be undone."""
    merged_at: Mapped[datetime] = _now()
    undone_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class MergeDismissal(Base):
    """A person said two entities are not the same: stop suggesting the merge (gap G8)."""

    __tablename__ = "merge_dismissals"
    __table_args__ = (CheckConstraint("entity_a < entity_b", name="ordered"),)

    entity_a: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("entities.id", ondelete="CASCADE"), primary_key=True
    )
    entity_b: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("entities.id", ondelete="CASCADE"), primary_key=True
    )
    token_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("api_tokens.id", ondelete="SET NULL")
    )
    dismissed_at: Mapped[datetime] = _now()


class Finding(Base):
    """An OCSF record. Partitioned by month on ``time`` (see the migration)."""

    __tablename__ = "findings"
    __table_args__ = (
        CheckConstraint("severity_id BETWEEN 0 AND 6 OR severity_id = 99", name="severity"),
        CheckConstraint(
            _one_of("status", ("new", "in_progress", "suppressed", "resolved")), name="status"
        ),
        # Unique constraints on a partitioned table must include the partition key.
        UniqueConstraint("source_id", "dedup_key", "time", name="uq_findings_source_dedup_time"),
        Index("ix_findings_time", "time"),
        # Finds a finding by its source key whatever its time (state-like findings).
        Index("ix_findings_source_dedup", "source_id", "dedup_key"),
        Index("ix_findings_problem_key", "problem_key"),
        Index("ix_findings_source_state_status", "source_id", "state", "status"),
        {"postgresql_partition_by": "RANGE (time)"},
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, server_default=func.gen_random_uuid()
    )
    time: Mapped[datetime] = mapped_column(DateTime(timezone=True), primary_key=True)
    # Findings outlive a deleted source until retention removes them.
    source_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("sources.id", ondelete="SET NULL")
    )
    dedup_key: Mapped[str] = mapped_column(Text)
    class_uid: Mapped[int] = mapped_column(Integer)
    category_uid: Mapped[int] = mapped_column(Integer)
    severity_id: Mapped[int] = mapped_column(SmallInteger)
    title: Mapped[str] = mapped_column(Text)
    # What the finding is an instance of: a CVE, a check or a rule (lykoi.core.problems).
    problem_key: Mapped[str] = mapped_column(Text)
    problem_title: Mapped[str] = mapped_column(Text)
    status: Mapped[str] = mapped_column(Text, server_default="new")
    ocsf: Mapped[dict[str, Any]] = mapped_column(JSONB)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    # State findings (a vulnerability present, a check failing) end when a full collection
    # no longer sees them; events (alerts) never do (ADR 0010).
    state: Mapped[bool] = mapped_column(Boolean, server_default=text("false"))
    last_collected_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    resolved_job_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    own_scan_job_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    """Set when the actor is Lykoi's own scanner during a scan (ADR 0022): the finding
    is suppressed, so it opens no incident and adds no risk."""
    ingested_at: Mapped[datetime] = _now()


class FindingEntity(Base):
    __tablename__ = "finding_entities"
    __table_args__ = (
        CheckConstraint(_one_of("role", ("affected", "actor", "target")), name="role"),
        ForeignKeyConstraint(
            ["finding_id", "finding_time"],
            ["findings.id", "findings.time"],
            ondelete="CASCADE",
            name="fk_finding_entities_finding_findings",
        ),
        Index("ix_finding_entities_entity_id", "entity_id"),
    )

    finding_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True)
    finding_time: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    entity_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("entities.id", ondelete="CASCADE"), primary_key=True
    )
    role: Mapped[str] = mapped_column(Text, primary_key=True)


class Incident(Base):
    __tablename__ = "incidents"
    __table_args__ = (
        CheckConstraint("severity_id BETWEEN 0 AND 6 OR severity_id = 99", name="severity"),
        CheckConstraint(_one_of("status", ("open", "acknowledged", "resolved")), name="status"),
        Index("ix_incidents_status_last_seen", "status", "last_seen"),
    )

    id: Mapped[uuid.UUID] = _uuid_pk()
    title: Mapped[str] = mapped_column(Text)
    severity_id: Mapped[int] = mapped_column(SmallInteger)
    status: Mapped[str] = mapped_column(Text, server_default="open")
    rule_id: Mapped[str] = mapped_column(Text)
    # Rule family, anchor entities and window: a match inside it updates this incident.
    dedup_key: Mapped[str | None] = mapped_column(Text, unique=True)
    explanation: Mapped[dict[str, Any]] = mapped_column(JSONB, server_default=text("'{}'::jsonb"))
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # Who or what resolved it: {"kind": "token", "token_id": ...}, {"kind": "source", ...}
    # or {"kind": "quiet", "days": 7} (ADR 0010).
    resolved_by: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = _now()
    updated_at: Mapped[datetime] = _now()


class IncidentFinding(Base):
    __tablename__ = "incident_findings"
    __table_args__ = (
        ForeignKeyConstraint(
            ["finding_id", "finding_time"],
            ["findings.id", "findings.time"],
            ondelete="CASCADE",
            name="fk_incident_findings_finding_findings",
        ),
    )

    incident_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("incidents.id", ondelete="CASCADE"), primary_key=True
    )
    finding_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True)
    finding_time: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class IncidentEntity(Base):
    __tablename__ = "incident_entities"

    incident_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("incidents.id", ondelete="CASCADE"), primary_key=True
    )
    entity_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("entities.id", ondelete="CASCADE"), primary_key=True
    )


class RiskContribution(Base):
    """One reason an entity's risk goes up. The score is the sum (ADR 0004)."""

    __tablename__ = "risk_contributions"
    __table_args__ = (
        CheckConstraint(_one_of("domain", RISK_DOMAINS), name="domain"),
        CheckConstraint("(finding_id IS NOT NULL) <> (incident_id IS NOT NULL)", name="one_reason"),
        ForeignKeyConstraint(
            ["finding_id", "finding_time"],
            ["findings.id", "findings.time"],
            ondelete="CASCADE",
            name="fk_risk_contributions_finding_findings",
        ),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    entity_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("entities.id", ondelete="CASCADE"), index=True
    )
    domain: Mapped[str] = mapped_column(Text)
    points: Mapped[Decimal] = mapped_column(Numeric(6, 2))
    reason: Mapped[str] = mapped_column(Text)
    finding_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    finding_time: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    incident_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("incidents.id", ondelete="CASCADE")
    )
    computed_at: Mapped[datetime] = _now()


class Job(Base):
    """The task queue on PostgreSQL. Runners take work with SELECT … FOR UPDATE SKIP LOCKED."""

    __tablename__ = "jobs"
    __table_args__ = (
        CheckConstraint(_one_of("kind", ("collect", "live", "import", "run")), name="kind"),
        CheckConstraint(
            _one_of("status", ("queued", "running", "succeeded", "failed", "cancelled")),
            name="status",
        ),
        Index(
            "ix_jobs_queued", "source_id", "run_after", postgresql_where=text("status = 'queued'")
        ),
    )

    id: Mapped[uuid.UUID] = _uuid_pk()
    source_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("sources.id", ondelete="CASCADE"))
    kind: Mapped[str] = mapped_column(Text)
    status: Mapped[str] = mapped_column(Text, server_default="queued")
    params: Mapped[dict[str, Any]] = mapped_column(JSONB, server_default=text("'{}'::jsonb"))
    attempts: Mapped[int] = mapped_column(Integer, server_default="0")
    run_after: Mapped[datetime] = _now()
    locked_by: Mapped[str | None] = mapped_column(Text)
    locked_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = _now()
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    error: Mapped[str | None] = mapped_column(Text)
    # What the run did: counts from ingest (lykoi.core.ingest.IngestStats.as_dict).
    result: Mapped[dict[str, Any] | None] = mapped_column(JSONB)


class ScanWindow(Base):
    """An address Lykoi's own scanner probes from, during one run (ADR 0022). Open while
    the run's job is; what other sources see from it then is the scan, not an attack."""

    __tablename__ = "scan_windows"

    job_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("jobs.id", ondelete="CASCADE"), primary_key=True
    )
    address: Mapped[str] = mapped_column(Text, primary_key=True)
    source_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("sources.id", ondelete="CASCADE"), index=True
    )
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class IntelIndicator(Base):
    """An indicator an intelligence source lists (ADR 0017). Never an entity: it is
    matched against the identifiers of entities other sources reported."""

    __tablename__ = "intel_indicators"
    __table_args__ = (
        UniqueConstraint(
            "source_id", "scheme", "value", "feed", "threat", name="uq_intel_indicators"
        ),
        Index("ix_intel_indicators_scheme_value", "scheme", "value"),
    )

    id: Mapped[uuid.UUID] = _uuid_pk()
    source_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("sources.id", ondelete="CASCADE"))
    scheme: Mapped[str] = mapped_column(Text)
    value: Mapped[str] = mapped_column(Text)
    feed: Mapped[str] = mapped_column(Text)
    threat: Mapped[str] = mapped_column(Text)
    confidence: Mapped[int] = mapped_column(SmallInteger)
    reference: Mapped[str | None] = mapped_column(Text)
    url: Mapped[str | None] = mapped_column(Text)
    first_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    collected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class CveIntel(Base):
    """What intelligence sources know about one CVE: KEV and EPSS (ADR 0017)."""

    __tablename__ = "cve_intel"

    cve: Mapped[str] = mapped_column(Text, primary_key=True)
    source_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("sources.id", ondelete="CASCADE"), primary_key=True
    )
    kev: Mapped[bool | None] = mapped_column(Boolean)
    kev_added: Mapped[date | None] = mapped_column(Date)
    ransomware: Mapped[bool | None] = mapped_column(Boolean)
    epss: Mapped[float | None] = mapped_column(Float)
    epss_percentile: Mapped[float | None] = mapped_column(Float)
    collected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class Import(Base):
    """A results file pushed to the API (Import and Managed modes)."""

    __tablename__ = "imports"
    __table_args__ = (
        CheckConstraint(
            _one_of("status", ("received", "processing", "done", "failed")), name="status"
        ),
    )

    id: Mapped[uuid.UUID] = _uuid_pk()
    source_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("sources.id", ondelete="CASCADE"))
    job_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("jobs.id", ondelete="SET NULL"))
    status: Mapped[str] = mapped_column(Text, server_default="received")
    filename: Mapped[str] = mapped_column(Text)
    sha256: Mapped[str] = mapped_column(Text)
    size_bytes: Mapped[int] = mapped_column(BigInteger)
    records: Mapped[int | None] = mapped_column(Integer)
    error: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = _now()
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class ImportChunk(Base):
    """Part of an uploaded file, until the worker reads it (ADR 0011).

    The table is UNLOGGED (migration 0011): no WAL, emptied after a crash.
    """

    __tablename__ = "import_chunks"

    import_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("imports.id", ondelete="CASCADE"), primary_key=True
    )
    seq: Mapped[int] = mapped_column(Integer, primary_key=True)
    data: Mapped[bytes] = mapped_column(LargeBinary)


class ApiToken(Base):
    """A bearer token. Only its SHA-256 hash is stored (ADR 0005)."""

    __tablename__ = "api_tokens"
    __table_args__ = (
        CheckConstraint(_one_of("kind", ("user", "runner")), name="kind"),
        # Runner tokens serve every source of one connector (ADR 0006).
        CheckConstraint("(kind = 'runner') = (connector IS NOT NULL)", name="runner_has_connector"),
        CheckConstraint("octet_length(token_hash) = 32", name="hash_length"),
    )

    id: Mapped[uuid.UUID] = _uuid_pk()
    name: Mapped[str] = mapped_column(Text)
    kind: Mapped[str] = mapped_column(Text)
    token_hash: Mapped[bytes] = mapped_column(LargeBinary, unique=True)
    prefix: Mapped[str] = mapped_column(Text)
    scopes: Mapped[list[str]] = mapped_column(ARRAY(Text))
    connector: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = _now()
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # A runner's own check (RunnerSpec.check): why its tool cannot work, None when it can.
    runner_problem: Mapped[str | None] = mapped_column(Text)
    runner_checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class ApiSession(Base):
    """A portal session opened with a user token (ADR 0008). Only the cookie's hash is stored."""

    __tablename__ = "api_sessions"
    __table_args__ = (CheckConstraint("octet_length(secret_hash) = 32", name="hash_length"),)

    id: Mapped[uuid.UUID] = _uuid_pk()
    token_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("api_tokens.id", ondelete="CASCADE"), index=True
    )
    secret_hash: Mapped[bytes] = mapped_column(LargeBinary, unique=True)
    created_at: Mapped[datetime] = _now()
    last_used_at: Mapped[datetime] = _now()
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class AuditEntry(Base):
    """One API call. Never stores request or response bodies (ADR 0005)."""

    __tablename__ = "audit_log"
    __table_args__ = (
        CheckConstraint(_one_of("outcome", ("allowed", "denied", "error")), name="outcome"),
        Index("ix_audit_log_at", "at"),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    at: Mapped[datetime] = _now()
    token_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("api_tokens.id", ondelete="SET NULL"), index=True
    )
    method: Mapped[str] = mapped_column(Text)
    route: Mapped[str] = mapped_column(Text)
    resource_id: Mapped[str | None] = mapped_column(Text)
    status: Mapped[int] = mapped_column(SmallInteger)
    outcome: Mapped[str] = mapped_column(Text)
    client_ip: Mapped[str | None] = mapped_column(INET)
