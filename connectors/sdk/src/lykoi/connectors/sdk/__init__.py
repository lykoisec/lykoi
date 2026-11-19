# SPDX-License-Identifier: AGPL-3.0-or-later
"""Common interface and test helpers for Lykoi connectors.

Every connector subclasses :class:`Connector` and implements ``collect``,
``normalize`` and ``entities``. See ``connector.py`` for the contract.
"""

from lykoi.connectors.sdk.connector import Connector
from lykoi.connectors.sdk.models import (
    ConnectorInfo,
    EntityKind,
    EntityRef,
    RawRecord,
    RelationshipRef,
)

__all__ = [
    "Connector",
    "ConnectorInfo",
    "EntityKind",
    "EntityRef",
    "RawRecord",
    "RelationshipRef",
]
