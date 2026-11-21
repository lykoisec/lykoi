# SPDX-License-Identifier: AGPL-3.0-or-later
"""Data types exchanged between connectors and the Lykoi core (ADR 0004)."""

import ipaddress
from datetime import UTC, datetime
from enum import StrEnum
from typing import Literal

from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    JsonValue,
    ValidationInfo,
    field_validator,
)


class _Frozen(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class RawRecord(_Frozen):
    """One record exactly as read from a source, before normalisation.

    ``data`` is untrusted: it may contain text written by an attacker. Code
    must never execute it, render it as HTML or treat it as instructions.
    """

    source: str
    """Name of the connector that read the record, for example ``"wazuh"``."""

    kind: str
    """Type of record in the source's terms, for example ``"alert"`` or ``"agent"``."""

    observed_at: AwareDatetime
    """When the source observed the record. Always normalised to UTC."""

    data: dict[str, JsonValue]
    """The payload as returned by the source."""

    @field_validator("observed_at")
    @classmethod
    def _to_utc(cls, value: datetime) -> datetime:
        return value.astimezone(UTC)


class EntityKind(StrEnum):
    """The kinds of entity Lykoi tracks (ADR 0004)."""

    HOST = "host"
    IP = "ip"
    USER = "user"
    SERVICE = "service"
    CLOUD_ACCOUNT = "cloud_account"
    CLOUD_RESOURCE = "cloud_resource"
    CONTAINER_IMAGE = "container_image"


class Strength(StrEnum):
    """Whether an identifier can merge entities on its own (ADR 0004)."""

    STRONG = "strong"
    """Names exactly one real thing, everywhere and for a long time. Can merge."""

    WEAK = "weak"
    """Can repeat or change. Searchable and suggestive, never merges."""


IdentifierScheme = Literal[
    # Strong
    "aws_instance_id",
    "aws_arn",
    "aws_account_id",
    "azure_resource_id",
    "gcp_resource_name",
    "image_digest",
    "wazuh_agent",
    "ad_sid",
    "entra_object_id",
    "ip",
    "source_object",
    "k8s_cluster",
    "k8s_uid",
    # Weak
    "hostname",
    "fqdn",
    "mac",
    "image_name",
    "user_name",
    "email",
    "service_endpoint",
]

STRENGTH: dict[str, Strength] = {
    "aws_instance_id": Strength.STRONG,
    "aws_arn": Strength.STRONG,
    "aws_account_id": Strength.STRONG,
    "azure_resource_id": Strength.STRONG,
    "gcp_resource_name": Strength.STRONG,
    "image_digest": Strength.STRONG,
    "wazuh_agent": Strength.STRONG,
    "ad_sid": Strength.STRONG,
    "entra_object_id": Strength.STRONG,
    "ip": Strength.STRONG,
    "source_object": Strength.STRONG,
    "k8s_cluster": Strength.STRONG,  # the context name: unique across clusters (ADR 0012)
    "k8s_uid": Strength.STRONG,  # a Kubernetes object's UID
    "hostname": Strength.WEAK,
    "fqdn": Strength.WEAK,
    "mac": Strength.WEAK,
    "image_name": Strength.WEAK,
    "user_name": Strength.WEAK,
    "email": Strength.WEAK,
    "service_endpoint": Strength.WEAK,
}
"""Strength of every identifier scheme. Adding a scheme is a reviewed SDK change."""

_CASE_INSENSITIVE = {"hostname", "fqdn", "mac", "email", "image_digest", "aws_instance_id"}


class Identifier(_Frozen):
    """One way a source names an entity, as a ``(scheme, value)`` pair.

    Values are normalised so the same thing always compares equal: surrounding
    whitespace is removed, case-insensitive schemes are lowercased and IP
    addresses are written in their canonical form.
    """

    scheme: IdentifierScheme
    value: str = Field(min_length=1, max_length=2048)

    @field_validator("value")
    @classmethod
    def _normalise(cls, value: str, info: ValidationInfo) -> str:
        value = value.strip()
        if not value:
            raise ValueError("identifier value is empty")
        scheme = info.data.get("scheme")
        if scheme == "ip":
            return str(ipaddress.ip_address(value))
        if scheme in _CASE_INSENSITIVE:
            return value.lower()
        return value

    @property
    def strength(self) -> Strength:
        return STRENGTH[self.scheme]


FindingRole = Literal["affected", "actor", "target"]


class EntityRef(_Frozen):
    """An entity as a source sees it. The core resolves it to a stored entity.

    Connectors never decide which stored entity a reference means: they only
    report what the source knows (ADR 0004).

    Identifier scheme ``source_object`` is for things that only exist inside
    one source and have no global ID, such as a listening port on a Wazuh
    agent: its value is ``<connector>:<instance>:<the source's own ID>``.
    """

    kind: EntityKind
    identifiers: tuple[Identifier, ...] = Field(min_length=1)
    display_name: str | None = Field(default=None, max_length=512)
    """Human-readable name, from source data, so untrusted."""

    attributes: dict[str, JsonValue] = Field(default_factory=dict)
    """Extra facts from the source (OS, region, image tag…). Untrusted."""

    role: FindingRole = "affected"
    """The entity's part in the findings of the same record: ``affected`` (the
    asset the finding is about), ``actor`` (who or what acted, such as an
    attacking IP) or ``target``."""

    @property
    def strong_identifiers(self) -> tuple[Identifier, ...]:
        return tuple(i for i in self.identifiers if i.strength is Strength.STRONG)


class RelationshipKind(StrEnum):
    """Typed, directed relationships between entities (ADR 0004)."""

    HAS_IP = "has_ip"
    RUNS_ON = "runs_on"
    RUNS_IMAGE = "runs_image"
    BELONGS_TO = "belongs_to"
    EXPOSES = "exposes"
    LOGGED_INTO = "logged_into"
    CONNECTED_TO = "connected_to"


class RelationshipRef(_Frozen):
    """A directed relationship between two entity references."""

    kind: RelationshipKind
    source_entity: EntityRef
    target_entity: EntityRef


class IngestMode(StrEnum):
    """How data reaches Lykoi (ADR 0003)."""

    CONNECT = "connect"
    """Lykoi reads the tool's API."""

    IMPORT = "import"
    """Results files are pushed to the Lykoi API."""

    MANAGED = "managed"
    """A Lykoi runner executes the tool and imports its results."""


class ConnectorInfo(_Frozen):
    """Static description of a connector."""

    name: str = Field(pattern=r"^[a-z][a-z0-9_-]{1,31}$")
    """Short, lowercase name, used as ``RawRecord.source``. For example ``"wazuh"``."""

    version: str
    """Version of the connector package."""

    supported_source_versions: str
    """Versions of the source tool the connector supports, as a PEP 440 specifier
    (for example ``">=4.8,<5"``)."""

    display_name: str = ""
    """Name to show people, for example ``"Wazuh"``. Defaults to ``name``."""

    description: str = ""
    """One line on what the connector brings into Lykoi."""
