# SPDX-License-Identifier: AGPL-3.0-or-later
"""Common interfaces and test helpers for Lykoi connectors.

Every connector subclasses :class:`Connector` plus one class per ingest mode it
supports (:class:`ApiSource`, :class:`FileSource`, :class:`ManagedSource`).
See ``connector.py`` for the contract and ADR 0003 and 0004 for the reasons.
"""

from lykoi.connectors.sdk.attack import CORRELATED_TECHNIQUES
from lykoi.connectors.sdk.connector import (
    ApiSource,
    CheckCode,
    CheckFailed,
    CheckResult,
    Connector,
    Enrolment,
    EnrolmentCommand,
    ExternalLink,
    FileSource,
    ManagedSource,
    NoSettings,
    RunnerSpec,
)
from lykoi.connectors.sdk.intel import (
    INDICATOR_TYPE,
    MATCHED_KINDS,
    CveFact,
    Indicator,
    IntelSource,
    match_record,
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
from lykoi.connectors.sdk.pem import normalize_pem

__all__ = [
    "CORRELATED_TECHNIQUES",
    "INDICATOR_TYPE",
    "MATCHED_KINDS",
    "REFERENCE_IDENTIFIERS",
    "RELATIONSHIP_PAIRS",
    "STRENGTH",
    "ApiSource",
    "CheckCode",
    "CheckFailed",
    "CheckResult",
    "Connector",
    "ConnectorInfo",
    "CveFact",
    "Enrolment",
    "EnrolmentCommand",
    "EntityKind",
    "EntityRef",
    "ExternalLink",
    "FileSource",
    "FindingRole",
    "Identifier",
    "IdentifierScheme",
    "Indicator",
    "IngestMode",
    "IntelSource",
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
    "match_record",
    "normalize_pem",
    "strength",
]
