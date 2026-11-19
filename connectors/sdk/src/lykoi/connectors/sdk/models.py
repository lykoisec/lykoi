# SPDX-License-Identifier: AGPL-3.0-or-later
"""Data types exchanged between connectors and the Lykoi core.

``EntityRef`` and ``RelationshipRef`` are provisional. They will be replaced
or extended when the entity model is designed.
"""

from datetime import UTC, datetime
from typing import Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict, JsonValue, field_validator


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
    """The payload as returned by the source API."""

    @field_validator("observed_at")
    @classmethod
    def _to_utc(cls, value: datetime) -> datetime:
        return value.astimezone(UTC)


EntityKind = Literal["host", "ip", "user", "cloud_resource", "service"]
"""Kinds of entity Lykoi tracks in the MVP."""


class EntityRef(_Frozen):
    """An entity seen in a record, identified by what the source knows about it.

    Entity resolution in the core merges references from different sources
    that point to the same real asset.
    """

    kind: EntityKind
    identifiers: dict[str, str]
    """Identifiers known to the source, for example ``{"hostname": "web-01"}``."""

    source: str
    """Name of the connector that produced the reference."""


class RelationshipRef(_Frozen):
    """A directed relationship between two entities, for example host ``has_ip`` IP."""

    kind: str
    source_entity: EntityRef
    target_entity: EntityRef


class ConnectorInfo(_Frozen):
    """Static description of a connector."""

    name: str
    """Short, lowercase name, used as ``RawRecord.source``. For example ``"wazuh"``."""

    version: str
    """Version of the connector package."""

    supported_source_versions: str
    """Versions of the source tool the connector supports, as a PEP 440 specifier
    (for example ``">=4.8,<5"``)."""
