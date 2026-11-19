# SPDX-License-Identifier: AGPL-3.0-or-later
"""Common interfaces and test helpers for Lykoi connectors.

Every connector subclasses :class:`Connector` plus one class per ingest mode it
supports (:class:`ApiSource`, :class:`FileSource`, :class:`ManagedSource`).
See ``connector.py`` for the contract and ADR 0003 and 0004 for the reasons.
"""

from lykoi.connectors.sdk.connector import (
    ApiSource,
    Connector,
    FileSource,
    ManagedSource,
    RunnerSpec,
)
from lykoi.connectors.sdk.models import (
    STRENGTH,
    ConnectorInfo,
    EntityKind,
    EntityRef,
    Identifier,
    IdentifierScheme,
    IngestMode,
    RawRecord,
    RelationshipKind,
    RelationshipRef,
    Strength,
)

__all__ = [
    "STRENGTH",
    "ApiSource",
    "Connector",
    "ConnectorInfo",
    "EntityKind",
    "EntityRef",
    "FileSource",
    "Identifier",
    "IdentifierScheme",
    "IngestMode",
    "ManagedSource",
    "RawRecord",
    "RelationshipKind",
    "RelationshipRef",
    "RunnerSpec",
    "Strength",
]
