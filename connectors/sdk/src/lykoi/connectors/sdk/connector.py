# SPDX-License-Identifier: AGPL-3.0-or-later
"""The interface every Lykoi connector implements."""

from abc import ABC, abstractmethod
from collections.abc import AsyncIterator, Iterable
from datetime import datetime
from typing import ClassVar

from pydantic import BaseModel

from lykoi.connectors.sdk.models import ConnectorInfo, EntityRef, RawRecord, RelationshipRef


class Connector(ABC):
    """Base class for connectors.

    A connector reads from one source tool and turns what it reads into OCSF
    records and entity references. It has three steps:

    1. ``collect`` reads raw records from the source API. It is the only step
       that does I/O.
    2. ``normalize`` maps one raw record to OCSF.
    3. ``entities`` extracts entities and relationships from one raw record.

    ``normalize`` and ``entities`` must be pure functions of the record, so
    they can be tested against recorded data without the source running.

    Connectors are read-only. Response actions (isolate a host, block an IP)
    belong to a separate, explicitly permissioned interface, not to this one.

    Each connector takes its own configuration in ``__init__``. Secrets come
    from the environment, never from code.
    """

    info: ClassVar[ConnectorInfo]
    """Name, version and supported source versions. Every subclass sets it."""

    @abstractmethod
    def collect(self, *, since: datetime | None = None) -> AsyncIterator[RawRecord]:
        """Read records from the source.

        Implement it as an async generator (``async def`` with ``yield``).

        Args:
            since: Only return records observed at or after this time (UTC).
                ``None`` reads everything the source makes available.
        """

    @abstractmethod
    def normalize(self, record: RawRecord) -> Iterable[BaseModel]:
        """Map one raw record to zero or more OCSF records.

        Return instances of ``py-ocsf-models`` classes. A record that has no
        OCSF meaning (for example inventory that only feeds entities) maps to
        nothing.
        """

    @abstractmethod
    def entities(self, record: RawRecord) -> Iterable[EntityRef | RelationshipRef]:
        """Extract the entities and relationships one raw record reveals."""
