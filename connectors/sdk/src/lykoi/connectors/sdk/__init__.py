# SPDX-License-Identifier: AGPL-3.0-or-later
"""Common interfaces and test helpers for Lykoi connectors.

Every connector subclasses :class:`Connector` plus one class per ingest mode it
supports (:class:`ApiSource`, :class:`FileSource`, :class:`ManagedSource`).
See ``connector.py`` for the contract and ADR 0003 and 0004 for the reasons.
"""

from lykoi.connectors.sdk.connector import (
    ApiSource,
    CheckCode,
    CheckFailed,
    CheckResult,
    Connector,
    FileSource,
    ManagedSource,
    NoSettings,
    RunnerSpec,
)
from lykoi.connectors.sdk.jsonstream import iter_json_array
from lykoi.connectors.sdk.models import (
    REFERENCE_IDENTIFIERS,
    RELATIONSHIP_PAIRS,
    STRENGTH,
    ConnectorInfo,
    EntityKind,
    EntityRef,
    FindingRole,
    Identifier,
    IdentifierScheme,
    IngestMode,
    RawRecord,
    RelationshipKind,
    RelationshipRef,
    Strength,
    address_identifier,
    image_entity,
    ip_entity,
    is_global,
    strength,
)

__all__ = [
    "REFERENCE_IDENTIFIERS",
    "RELATIONSHIP_PAIRS",
    "STRENGTH",
    "ApiSource",
    "CheckCode",
    "CheckFailed",
    "CheckResult",
    "Connector",
    "ConnectorInfo",
    "EntityKind",
    "EntityRef",
    "FileSource",
    "FindingRole",
    "Identifier",
    "IdentifierScheme",
    "IngestMode",
    "ManagedSource",
    "NoSettings",
    "RawRecord",
    "RelationshipKind",
    "RelationshipRef",
    "RunnerSpec",
    "Strength",
    "address_identifier",
    "image_entity",
    "ip_entity",
    "is_global",
    "iter_json_array",
    "strength",
]
